package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"
)

type StagedAppRevision struct {
	Revision, RelDir, AbsDir string
	Files                    map[string]any
	Reused                   bool
}
type StagedPresetRevision struct {
	Revision, RelPath, AbsPath, SHA256 string
	Files                              map[string]any
	Reused                             bool
}
type VerifiedApp struct {
	AppDir          string
	Entry, Manifest map[string]any
}
type VerifiedPreset struct {
	Key, Path string
	Entry     map[string]any
}
type AppsLockSnapshot struct {
	homeDir string
	raw     map[string]any
}

func deepCloneAny(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = deepCloneAny(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = deepCloneAny(val)
		}
		return out
	default:
		return v
	}
}
func deepCloneMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	return deepCloneAny(m).(map[string]any)
}
func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
func resolveAppDirFromEntry(homeDir, appName string, ent map[string]any) string {
	if dir := strVal(ent["dir"]); dir != "" {
		return filepath.Join(homeDir, filepath.FromSlash(dir))
	}
	return filepath.Join(homeDir, "apps", appName)
}
func validateAppRevision(an, kd string, em, out map[string]any) error {
	revRaw, hasRev := em["revision"]
	dirRaw, hasDir := em["dir"]
	if (!hasRev || revRaw == nil) && (!hasDir || dirRaw == nil) {
		return nil
	}
	rev, okR := revRaw.(string)
	dir, okD := dirRaw.(string)
	if kd == "presets" || !okR || !okD || !trustRev16Re.MatchString(rev) || dir != "revs/apps/"+an+"/"+rev {
		return trustErr("TAMPER_DETECTED", "bad app revision:"+an, nil)
	}
	out["revision"], out["dir"] = rev, dir
	return nil
}
func validatePresetRevision(cp, pn, key, rp string, pm, out map[string]any) error {
	revRaw, hasRev := pm["revision"]
	rawFiles, hasFiles := pm["files"]
	if !hasRev || revRaw == nil {
		if strings.HasPrefix(rp, "revs/") {
			return trustErr("TAMPER_DETECTED", "unversioned preset under revs:"+key, nil)
		}
		return nil
	}
	rev, okR := revRaw.(string)
	base := "revs/presets/" + cp + "/" + pn + "/" + rev
	if !okR || !trustRev16Re.MatchString(rev) {
		return trustErr("TAMPER_DETECTED", "bad preset revision:"+key, nil)
	}
	if !((rp == base+".json" && (!hasFiles || rawFiles == nil)) || (rp == base+"/preset.json" && hasFiles && rawFiles != nil)) {
		return trustErr("TAMPER_DETECTED", "preset revision path mismatch:"+key, nil)
	}
	out["revision"] = rev
	return nil
}
func computeRev16(kindTag string, files map[string]any, label string) (string, error) {
	h := sha256.New()
	_, _ = h.Write([]byte("dg-rev-v1\n" + kindTag))
	for _, k := range sortedKeys(files) {
		rk, err := trustRel(k, label)
		if err != nil {
			return "", err
		}
		hv, err := trustHex64(strings.ToLower(strVal(files[k])), label+"/"+rk)
		if err != nil {
			return "", err
		}
		_, _ = h.Write([]byte(rk + "\x00" + hv + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil)[:8]), nil
}
func ComputeAppRevisionID(files map[string]any) (string, error) {
	return computeRev16("app\n", files, "app")
}
func ComputePresetRevisionID(presetSHA string, files map[string]any, isDir bool) (string, error) {
	if !isDir {
		return computeRev16("preset-flat\n", map[string]any{"preset.json": presetSHA}, "preset")
	}
	return computeRev16("preset-dir\n", files, "preset")
}
func NewAppStageDir(homeDir, appName string) (string, error) {
	an, err := trustID(appName, "app", "TRUST_ERROR")
	if err != nil {
		return "", err
	}
	parent := filepath.Join(homeDir, "revs", "apps", an)
	if err := trustNoSym(parent); err != nil {
		return "", err
	}
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", trustErr("BLOCKED_INFRA", "mkdir stage parent:"+parent, err)
	}
	return os.MkdirTemp(parent, ".stage-*")
}
func refreshReuse(absPath, retireMarker string) {
	_ = os.Remove(retireMarker)
	now := time.Now()
	if os.Chtimes(absPath, now, now) != nil {
		_ = ClearReadonly(absPath)
		_ = os.Chtimes(absPath, now, now)
		st, serr := os.Lstat(absPath)
		_ = SetReadonly(absPath, serr == nil && !st.IsDir() && st.Mode().Perm()&0o111 != 0)
	}
}
func finalizeStaged(stage, abs, retire string, isDir bool) (bool, error) {
	rm := func() { _ = ClearReadonlyTree(stage); _ = os.RemoveAll(stage) }
	if pathExists(abs) {
		rm()
		refreshReuse(abs, retire)
		return true, nil
	}
	if isDir {
		applyReadonlyTree(stage)
	} else {
		_ = os.Chmod(stage, 0o444)
	}
	if err := os.Rename(stage, abs); err != nil {
		rm()
		if pathExists(abs) {
			refreshReuse(abs, retire)
			return true, nil
		}
		return false, trustErr("BLOCKED_INFRA", "rename revision:"+abs, err)
	}
	_ = os.Remove(retire)
	return false, nil
}
func StageAppRevision(homeDir, appName, stageDir string) (*StagedAppRevision, error) {
	an, err := trustID(appName, "app", "TRUST_ERROR")
	if err != nil {
		return nil, err
	}
	if err := trustNoSym(stageDir); err != nil {
		return nil, err
	}
	files := map[string]any{}
	if err := filepath.WalkDir(stageDir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() || trustIgnoredMeta[d.Name()] {
			return werr
		}
		if !d.Type().IsRegular() {
			return trustErr("TAMPER_DETECTED", "non-regular file:"+p, nil)
		}
		rel, rerr := filepath.Rel(stageDir, p)
		sh, serr := SHA256File(p)
		if rerr != nil || serr != nil {
			return trustErr("TAMPER_DETECTED", "hash:"+p, serr)
		}
		files[filepath.ToSlash(rel)] = sh
		return nil
	}); err != nil {
		return nil, err
	}
	rev, err := ComputeAppRevisionID(files)
	if err != nil {
		return nil, err
	}
	parent := filepath.Join(homeDir, "revs", "apps", an)
	absDir := filepath.Join(parent, rev)
	reused, err := finalizeStaged(stageDir, absDir, filepath.Join(parent, ".retire-"+rev), true)
	if err != nil {
		return nil, err
	}
	return &StagedAppRevision{Revision: rev, RelDir: "revs/apps/" + an + "/" + rev, AbsDir: absDir, Files: files, Reused: reused}, nil
}
func StagePresetRevision(homeDir, provider, name string, presetRaw, agentsRaw []byte, isDir bool) (*StagedPresetRevision, error) {
	cp, err := trustID(provider, "provider", "TRUST_ERROR")
	if err != nil {
		return nil, err
	}
	pn, err := trustID(name, "preset", "TRUST_ERROR")
	if err != nil {
		return nil, err
	}
	parent := filepath.Join(homeDir, "revs", "presets", cp, pn)
	if err := trustNoSym(parent); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, trustErr("BLOCKED_INFRA", "mkdir preset parent:"+parent, err)
	}
	sum := sha256.Sum256(presetRaw)
	sha := hex.EncodeToString(sum[:])
	var files map[string]any
	if isDir {
		files = map[string]any{"preset.json": sha}
		if len(agentsRaw) > 0 {
			asum := sha256.Sum256(agentsRaw)
			files["AGENTS.md"] = hex.EncodeToString(asum[:])
		}
	}
	rev, err := ComputePresetRevisionID(sha, files, isDir)
	if err != nil {
		return nil, err
	}
	retire, baseRel := filepath.Join(parent, ".retire-"+rev), "revs/presets/"+cp+"/"+pn+"/"+rev
	absTarget, relPath, absPath := filepath.Join(parent, rev+".json"), baseRel+".json", filepath.Join(parent, rev+".json")
	if isDir {
		absTarget, relPath, absPath = filepath.Join(parent, rev), baseRel+"/preset.json", filepath.Join(parent, rev, "preset.json")
	}
	if pathExists(absTarget) {
		refreshReuse(absTarget, retire)
		return &StagedPresetRevision{Revision: rev, RelPath: relPath, AbsPath: absPath, SHA256: sha, Files: files, Reused: true}, nil
	}
	var stage string
	if !isDir {
		tmp, err := os.CreateTemp(parent, ".stage-*.tmp")
		if err != nil {
			return nil, trustErr("BLOCKED_INFRA", "create temp preset:"+parent, err)
		}
		stage = tmp.Name()
		_, wErr := tmp.Write(presetRaw)
		if wErr != nil || tmp.Sync() != nil || tmp.Close() != nil {
			_ = os.Remove(stage)
			return nil, trustErr("BLOCKED_INFRA", "write temp preset:"+stage, wErr)
		}
	} else {
		if stage, err = os.MkdirTemp(parent, ".stage-*"); err != nil {
			return nil, err
		}
		if err = os.WriteFile(filepath.Join(stage, "preset.json"), presetRaw, 0o600); err != nil {
			_ = os.RemoveAll(stage)
			return nil, err
		}
		if len(agentsRaw) > 0 {
			if err = os.WriteFile(filepath.Join(stage, "AGENTS.md"), agentsRaw, 0o600); err != nil {
				_ = os.RemoveAll(stage)
				return nil, err
			}
		}
	}
	reused, err := finalizeStaged(stage, absTarget, retire, isDir)
	if err != nil {
		return nil, err
	}
	return &StagedPresetRevision{Revision: rev, RelPath: relPath, AbsPath: absPath, SHA256: sha, Files: files, Reused: reused}, nil
}
func verifyNewRevisionTargets(homeDir string, prev, next map[string]any) error {
	pApps, _ := prev["apps"].(map[string]any)
	for name, raw := range next["apps"].(map[string]any) {
		dir := strVal(raw.(map[string]any)["dir"])
		if pe, ok := pApps[name].(map[string]any); dir == "" || (ok && strVal(pe["dir"]) == dir) {
			continue
		}
		if st, err := os.Stat(filepath.Join(homeDir, filepath.FromSlash(dir))); err != nil || !st.IsDir() {
			return trustErr("BLOCKED_INFRA", "missing staged app revision:"+dir, err)
		}
	}
	pPre, _ := prev["presets"].(map[string]any)
	for key, raw := range next["presets"].(map[string]any) {
		ent := raw.(map[string]any)
		rel := strVal(ent["path"])
		if pe, ok := pPre[key].(map[string]any); strVal(ent["revision"]) == "" || (ok && strVal(pe["path"]) == rel) {
			continue
		}
		if st, err := os.Stat(filepath.Join(homeDir, filepath.FromSlash(rel))); err != nil || !st.Mode().IsRegular() {
			return trustErr("BLOCKED_INFRA", "missing staged preset revision:"+rel, err)
		}
	}
	return nil
}
func ReadAppsLockSnapshot(homeDir string) (*AppsLockSnapshot, error) {
	raw, err := ReadAppsLock(homeDir)
	if err != nil {
		return nil, err
	}
	return &AppsLockSnapshot{homeDir: homeDir, raw: deepCloneMap(raw)}, nil
}
func NewSnapshotFromMap(homeDir string, lockData map[string]any) (*AppsLockSnapshot, error) {
	val, err := validateLock(lockData)
	if err != nil {
		return nil, err
	}
	return &AppsLockSnapshot{homeDir: homeDir, raw: deepCloneMap(val)}, nil
}
func (s *AppsLockSnapshot) AppNames() []string { return sortedKeys(s.raw["apps"].(map[string]any)) }
func (s *AppsLockSnapshot) PresetKeys() []string {
	return sortedKeys(s.raw["presets"].(map[string]any))
}
func (s *AppsLockSnapshot) RawClone() map[string]any { return deepCloneMap(s.raw) }
func (s *AppsLockSnapshot) AppEntry(name string) (map[string]any, bool) {
	ent, ok := s.raw["apps"].(map[string]any)[name].(map[string]any)
	return deepCloneMap(ent), ok
}
func (s *AppsLockSnapshot) PresetEntry(key string) (map[string]any, bool) {
	ent, ok := s.raw["presets"].(map[string]any)[key].(map[string]any)
	return deepCloneMap(ent), ok
}
func (s *AppsLockSnapshot) AppDir(appName string) (string, error) {
	an, err := trustID(appName, "app", "TRUST_ERROR")
	if err != nil {
		return "", err
	}
	ent, ok := s.raw["apps"].(map[string]any)[an].(map[string]any)
	if !ok {
		return "", trustErr("BLOCKED_INFRA", fmt.Sprintf("unlocked app:%q", an), nil)
	}
	if strVal(ent["kind"]) == "presets" && len(ent["files"].(map[string]any)) == 0 && strVal(ent["dir"]) == "" {
		return "", nil
	}
	return resolveAppDirFromEntry(s.homeDir, an, ent), nil
}
func (s *AppsLockSnapshot) VerifyApp(appName string) (*VerifiedApp, error) {
	ent, err := VerifyInstalledApp(s.homeDir, appName, s.raw)
	if err != nil {
		return nil, err
	}
	ad, err := s.AppDir(appName)
	if err != nil {
		return nil, err
	}
	mf := map[string]any{}
	if mp := filepath.Join(ad, "app.json"); ad != "" && pathExists(mp) {
		var raw any
		b, err := os.ReadFile(mp)
		if err != nil || json.Unmarshal(b, &raw) != nil {
			return nil, trustErr("TAMPER_DETECTED", "bad app.json:"+appName, err)
		}
		if mf, err = ValidateAppManifest(raw, appName); err != nil {
			return nil, err
		}
	}
	return &VerifiedApp{AppDir: ad, Entry: ent, Manifest: mf}, nil
}
func (s *AppsLockSnapshot) VerifyPreset(provider, name string, sources []map[string]any) (*VerifiedPreset, error) {
	p, err := verifyPresetLocked(s.homeDir, provider, name, s.raw, sources, true)
	if err != nil {
		return nil, err
	}
	key := provider + "/" + name
	ent, _ := s.PresetEntry(key)
	return &VerifiedPreset{Key: key, Path: p, Entry: ent}, nil
}
func (s *AppsLockSnapshot) IsAppSuperseded(appName string) (bool, error) {
	cur, err := ReadAppsLock(s.homeDir)
	return err == nil && !reflect.DeepEqual(s.raw["apps"].(map[string]any)[appName], cur["apps"].(map[string]any)[appName]), err
}
func (s *AppsLockSnapshot) IsPresetSuperseded(key string) (bool, error) {
	cur, err := ReadAppsLock(s.homeDir)
	return err == nil && !reflect.DeepEqual(s.raw["presets"].(map[string]any)[key], cur["presets"].(map[string]any)[key]), err
}
