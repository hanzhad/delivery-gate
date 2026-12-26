package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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

func deepCloneMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		switch t := v.(type) {
		case map[string]any:
			out[k] = deepCloneMap(t)
		case []any:
			out[k] = append([]any(nil), t...)
		default:
			out[k] = v
		}
	}
	return out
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
	if d := strVal(ent["dir"]); d != "" {
		return filepath.Join(homeDir, filepath.FromSlash(d))
	}
	return filepath.Join(homeDir, "apps", appName)
}
func validateAppRevision(an, kd string, em, out map[string]any) error {
	rr, hr := em["revision"]
	dr, hd := em["dir"]
	if (!hr || rr == nil) && (!hd || dr == nil) {
		return nil
	}
	rev, dir := strVal(rr), strVal(dr)
	if kd == "presets" || !trustRev16Re.MatchString(rev) || dir != "revs/apps/"+an+"/"+rev {
		return trustErr("TAMPER_DETECTED", "bad app revision:"+an, nil)
	}
	out["revision"], out["dir"] = rev, dir
	return nil
}
func validatePresetRevision(cp, pn, key, rp string, pm, out map[string]any) error {
	rr, hr := pm["revision"]
	rf, hf := pm["files"]
	if !hr || rr == nil {
		if strings.HasPrefix(rp, "revs/") {
			return trustErr("TAMPER_DETECTED", "unversioned preset under revs:"+key, nil)
		}
		return nil
	}
	rev, okR := rr.(string)
	base := "revs/presets/" + cp + "/" + pn + "/" + rev
	if !okR || !trustRev16Re.MatchString(rev) || !((rp == base+".json" && (!hf || rf == nil)) || (rp == base+"/preset.json" && hf && rf != nil)) {
		return trustErr("TAMPER_DETECTED", "bad preset revision:"+key, nil)
	}
	out["revision"] = rev
	return nil
}
func computeRev16(kindTag string, files map[string]any, label string) (string, error) {
	h := sha256.New()
	_, _ = h.Write([]byte("dg-rev-v1\n" + kindTag))
	for _, k := range sortedKeys(files) {
		rk, err := trustRel(k, label)
		hv, herr := trustHex64(strings.ToLower(strVal(files[k])), label+"/"+rk)
		if err != nil || herr != nil {
			return "", firstErr(err, herr)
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
	parent := filepath.Join(homeDir, "revs", "apps", an)
	if err != nil || trustNoSym(parent) != nil {
		return "", firstErr(err, trustNoSym(parent))
	}
	if err = os.MkdirAll(parent, 0o700); err != nil {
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
	handed := false
	defer func() {
		if !handed {
			_ = ClearReadonlyTree(stageDir)
			_ = os.RemoveAll(stageDir)
		}
	}()
	an, err := trustID(appName, "app", "TRUST_ERROR")
	if err != nil || trustNoSym(stageDir) != nil {
		return nil, firstErr(err, trustNoSym(stageDir))
	}
	files := map[string]any{}
	err = filepath.WalkDir(stageDir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() || trustIgnoredMeta[d.Name()] {
			return werr
		}
		rel, rerr := filepath.Rel(stageDir, p)
		sh, serr := SHA256File(p)
		if !d.Type().IsRegular() || rerr != nil || serr != nil {
			return trustErr("TAMPER_DETECTED", "bad staged file:"+p, serr)
		}
		files[filepath.ToSlash(rel)] = sh
		return nil
	})
	rev, rerr := ComputeAppRevisionID(files)
	if err != nil || rerr != nil {
		return nil, firstErr(err, rerr)
	}
	parent := filepath.Join(homeDir, "revs", "apps", an)
	absDir := filepath.Join(parent, rev)
	reused, ferr := finalizeStaged(stageDir, absDir, filepath.Join(parent, ".retire-"+rev), true)
	handed = ferr == nil
	return &StagedAppRevision{Revision: rev, RelDir: "revs/apps/" + an + "/" + rev, AbsDir: absDir, Files: files, Reused: reused}, ferr
}
func StagePresetRevision(homeDir, provider, name string, presetRaw, agentsRaw []byte, isDir bool) (*StagedPresetRevision, error) {
	cp, err1 := trustID(provider, "provider", "TRUST_ERROR")
	pn, err2 := trustID(name, "preset", "TRUST_ERROR")
	parent := filepath.Join(homeDir, "revs", "presets", cp, pn)
	if err1 != nil || err2 != nil || trustNoSym(parent) != nil || os.MkdirAll(parent, 0o700) != nil {
		return nil, firstErr(firstErr(err1, err2), trustErr("BLOCKED_INFRA", "bad preset parent:"+parent, nil))
	}
	shaBytes := sha256.Sum256(presetRaw)
	sha := hex.EncodeToString(shaBytes[:])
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
	retire, base := filepath.Join(parent, ".retire-"+rev), "revs/presets/"+cp+"/"+pn+"/"+rev
	target, rel, abs := filepath.Join(parent, rev+".json"), base+".json", filepath.Join(parent, rev+".json")
	if isDir {
		target, rel, abs = filepath.Join(parent, rev), base+"/preset.json", filepath.Join(parent, rev, "preset.json")
	}
	if pathExists(target) {
		refreshReuse(target, retire)
		return &StagedPresetRevision{Revision: rev, RelPath: rel, AbsPath: abs, SHA256: sha, Files: files, Reused: true}, nil
	}
	var stage string
	if !isDir {
		tmp, terr := os.CreateTemp(parent, ".stage-*.tmp")
		if terr != nil {
			return nil, trustErr("BLOCKED_INFRA", "create temp preset:"+parent, terr)
		}
		stage = tmp.Name()
		if _, wErr := tmp.Write(presetRaw); wErr != nil || tmp.Sync() != nil || tmp.Close() != nil {
			_ = os.Remove(stage)
			return nil, trustErr("BLOCKED_INFRA", "write temp preset:"+stage, wErr)
		}
	} else {
		if stage, err = os.MkdirTemp(parent, ".stage-*"); err != nil {
			return nil, err
		}
		w1, w2 := os.WriteFile(filepath.Join(stage, "preset.json"), presetRaw, 0o600), error(nil)
		if len(agentsRaw) > 0 {
			w2 = os.WriteFile(filepath.Join(stage, "AGENTS.md"), agentsRaw, 0o600)
		}
		if w1 != nil || w2 != nil {
			_ = os.RemoveAll(stage)
			return nil, firstErr(w1, w2)
		}
	}
	reused, ferr := finalizeStaged(stage, target, retire, isDir)
	return &StagedPresetRevision{Revision: rev, RelPath: rel, AbsPath: abs, SHA256: sha, Files: files, Reused: reused}, ferr
}
func verifyNewRevisionTargets(homeDir string, prev, next map[string]any) error {
	for _, spec := range []struct {
		sec, key string
		wantDir  bool
	}{{"apps", "dir", true}, {"presets", "path", false}} {
		pMap, _ := prev[spec.sec].(map[string]any)
		for k, raw := range next[spec.sec].(map[string]any) {
			ent := raw.(map[string]any)
			rel := strVal(ent[spec.key])
			if pe, ok := pMap[k].(map[string]any); rel == "" || (spec.sec == "presets" && strVal(ent["revision"]) == "") || (ok && strVal(pe[spec.key]) == rel) {
				continue
			}
			if st, err := os.Stat(filepath.Join(homeDir, filepath.FromSlash(rel))); err != nil || st.IsDir() != spec.wantDir || (!spec.wantDir && !st.Mode().IsRegular()) {
				return trustErr("BLOCKED_INFRA", "missing staged "+spec.sec+" revision:"+rel, err)
			}
		}
	}
	return nil
}
func ReadAppsLockSnapshot(homeDir string) (*AppsLockSnapshot, error) {
	raw, err := ReadAppsLock(homeDir)
	return &AppsLockSnapshot{homeDir: homeDir, raw: deepCloneMap(raw)}, err
}
func NewSnapshotFromMap(homeDir string, lockData map[string]any) (*AppsLockSnapshot, error) {
	val, err := validateLock(lockData)
	return &AppsLockSnapshot{homeDir: homeDir, raw: deepCloneMap(val)}, err
}
func (s *AppsLockSnapshot) AppNames() []string { return sortedKeys(s.raw["apps"].(map[string]any)) }
func (s *AppsLockSnapshot) PresetKeys() []string {
	return sortedKeys(s.raw["presets"].(map[string]any))
}
func (s *AppsLockSnapshot) RawClone() map[string]any { return deepCloneMap(s.raw) }
func (s *AppsLockSnapshot) ent(sec, k string) (map[string]any, bool) {
	e, ok := s.raw[sec].(map[string]any)[k].(map[string]any)
	return deepCloneMap(e), ok
}
func (s *AppsLockSnapshot) AppEntry(name string) (map[string]any, bool) { return s.ent("apps", name) }
func (s *AppsLockSnapshot) PresetEntry(key string) (map[string]any, bool) {
	return s.ent("presets", key)
}
func (s *AppsLockSnapshot) AppDir(appName string) (string, error) {
	an, err := trustID(appName, "app", "TRUST_ERROR")
	ent, ok := s.raw["apps"].(map[string]any)[an].(map[string]any)
	if err != nil || !ok {
		return "", firstErr(err, trustErr("BLOCKED_INFRA", "unlocked app:"+an, nil))
	}
	if strVal(ent["kind"]) == "presets" && len(ent["files"].(map[string]any)) == 0 && strVal(ent["dir"]) == "" {
		return "", nil
	}
	return resolveAppDirFromEntry(s.homeDir, an, ent), nil
}
func (s *AppsLockSnapshot) VerifyApp(appName string) (*VerifiedApp, error) {
	ent, err := VerifyInstalledApp(s.homeDir, appName, s.raw)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if sup, serr := s.IsAppSuperseded(appName); serr == nil && sup {
				return nil, trustErr("BLOCKED_INFRA", "stale app snapshot:"+appName+" (superseded by newer revision)", err)
			}
		}
		return nil, err
	}
	ad, aerr := s.AppDir(appName)
	if aerr != nil {
		return nil, aerr
	}
	mf := map[string]any{}
	if mp := filepath.Join(ad, "app.json"); ad != "" && pathExists(mp) {
		var raw any
		b, rerr := os.ReadFile(mp)
		if rerr != nil || json.Unmarshal(b, &raw) != nil {
			return nil, trustErr("TAMPER_DETECTED", "bad app.json:"+appName, rerr)
		}
		if mf, err = ValidateAppManifest(raw, appName); err != nil {
			return nil, err
		}
	}
	return &VerifiedApp{AppDir: ad, Entry: ent, Manifest: mf}, nil
}
func (s *AppsLockSnapshot) VerifyPreset(provider, name string, sources []map[string]any) (*VerifiedPreset, error) {
	key := provider + "/" + name
	p, err := verifyPresetLocked(s.homeDir, provider, name, s.raw, sources, true)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if sup, serr := s.IsPresetSuperseded(key); serr == nil && sup {
				return nil, trustErr("BLOCKED_INFRA", "stale preset snapshot:"+key+" (superseded by newer revision)", err)
			}
		}
		return nil, err
	}
	ent, _ := s.PresetEntry(key)
	return &VerifiedPreset{Key: key, Path: p, Entry: ent}, nil
}
func (s *AppsLockSnapshot) isSup(sec, k string) (bool, error) {
	cur, err := ReadAppsLock(s.homeDir)
	return err == nil && !reflect.DeepEqual(s.raw[sec].(map[string]any)[k], cur[sec].(map[string]any)[k]), err
}
func (s *AppsLockSnapshot) IsAppSuperseded(appName string) (bool, error) {
	return s.isSup("apps", appName)
}
func (s *AppsLockSnapshot) IsPresetSuperseded(key string) (bool, error) {
	return s.isSup("presets", key)
}
