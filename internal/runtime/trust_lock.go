package runtime

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

var (
	trustIgnoredMeta    = rtSet(".DS_Store Thumbs.db desktop.ini")
	trustDocFiles       = []string{"AGENTS.md", "SKILL.md"}
	lockMuGuard         sync.Mutex
	lockMuMap           = map[string]*sync.Mutex{}
	trustLockStaleTTL   = 120 * time.Second
	trustLockTimeout    = 5 * time.Second
	isTrustLockPIDAlive = defaultIsTrustLockPIDAlive
	trustRev16Re        = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

type trustLockMeta struct {
	PID       int    `json:"pid"`
	CreatedAt int64  `json:"created_at"`
	Token     string `json:"token"`
}

func defaultIsTrustLockPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	if pid == os.Getpid() {
		return true
	}
	return isProcessAliveOS(pid)
}

func isStaleTrustLock(lockPath string, now time.Time, staleTTL time.Duration) bool {
	info, err := os.Lstat(lockPath)
	if err != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		return false
	}
	if len(raw) == 1 {
		return true
	}
	age := now.Sub(info.ModTime())
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return age >= time.Second
	}
	var meta trustLockMeta
	if json.Unmarshal(trimmed, &meta) != nil || meta.PID <= 0 || meta.CreatedAt <= 0 {
		return age >= time.Second
	}
	if staleTTL > 0 && now.Unix()-meta.CreatedAt >= int64(staleTTL.Seconds()) {
		return true
	}
	return !isTrustLockPIDAlive(meta.PID)
}

func trustLockToken() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%d-%s", os.Getpid(), hex.EncodeToString(b[:]))
}

func createTrustLockFile(lockPath, token string) error {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	payload, _ := json.Marshal(trustLockMeta{PID: os.Getpid(), CreatedAt: time.Now().Unix(), Token: token})
	_, wErr := f.Write(payload)
	_ = f.Chmod(0o600)
	cErr := f.Close()
	if wErr != nil {
		_ = os.Remove(lockPath)
		return wErr
	}
	return cErr
}

// tryReclaimTrustLock serializes stale lock removal behind an exclusive .reclaim sentinel
// and re-validates staleness before unlinking so a concurrent contender cannot delete a fresh lock.
func tryReclaimTrustLock(lockPath, token string, staleTTL time.Duration) (bool, error) {
	reclaimPath := lockPath + ".reclaim"
	if err := trustNoSym(reclaimPath); err != nil {
		return false, err
	}
	rf, err := os.OpenFile(reclaimPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			if info, sErr := os.Lstat(reclaimPath); sErr == nil && !info.IsDir() && info.Mode()&os.ModeSymlink == 0 && time.Since(info.ModTime()) >= 5*time.Second {
				_ = os.Remove(reclaimPath)
			}
			return false, nil
		}
		return false, err
	}
	_ = rf.Close()
	defer func() { _ = os.Remove(reclaimPath) }()
	if !isStaleTrustLock(lockPath, time.Now(), staleTTL) {
		return false, nil
	}
	if err := os.Remove(lockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err := createTrustLockFile(lockPath, token); err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func withHint(msg, hint string) string {
	if strings.Contains(msg, "delivery-gate ") {
		return msg
	}
	return msg + ". " + hint
}

func withLockfileMutex(homeDir string, fn func() error) error {
	if err := trustNoSym(homeDir); err != nil {
		return err
	}
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		return err
	}
	lp := AppsLockMutexPath(homeDir)
	if err := trustNoSym(lp); err != nil {
		return err
	}
	key := resolveAbs(lp)
	lockMuGuard.Lock()
	mu, ok := lockMuMap[key]
	if !ok {
		mu = &sync.Mutex{}
		lockMuMap[key] = mu
	}
	lockMuGuard.Unlock()
	mu.Lock()
	defer mu.Unlock()
	token := trustLockToken()
	deadline := time.Now().Add(trustLockTimeout)
	for {
		err := createTrustLockFile(lp, token)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) {
			return trustErr("TRUST_ERROR", fmt.Sprintf("apps.lock mutex acquire failed: %v", err), err)
		}
		if isStaleTrustLock(lp, time.Now(), trustLockStaleTTL) {
			acquired, rErr := tryReclaimTrustLock(lp, token, trustLockStaleTTL)
			if rErr != nil {
				var te *TrustError
				if errors.As(rErr, &te) {
					return rErr
				}
				return trustErr("TRUST_ERROR", fmt.Sprintf("apps.lock mutex reclaim failed: %v", rErr), rErr)
			}
			if acquired {
				break
			}
		}
		if time.Now().After(deadline) {
			return trustErr("TRUST_ERROR", fmt.Sprintf("apps.lock mutex acquire timeout: %s", lp), os.ErrExist)
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer func() {
		shouldRemove := true
		if raw, err := os.ReadFile(lp); err == nil {
			var cur trustLockMeta
			if json.Unmarshal(bytes.TrimSpace(raw), &cur) == nil && cur.Token != "" && cur.Token != token {
				shouldRemove = false
			}
		}
		if shouldRemove {
			_ = os.Remove(lp)
		}
	}()
	return fn()
}

func validateLock(raw any) (map[string]any, error) {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, trustErr("TAMPER_DETECTED", "bad lockfile", nil)
	}
	if sc, ok := asIntStrict(m["schema"]); !ok || sc != 1 {
		return nil, trustErr("TAMPER_DETECTED", "bad lockfile", nil)
	}
	rawApps, okA := m["apps"].(map[string]any)
	if m["apps"] == nil {
		rawApps, okA = map[string]any{}, true
	}
	rawPresets, okP := m["presets"].(map[string]any)
	if m["presets"] == nil {
		rawPresets, okP = map[string]any{}, true
	}
	if !okA || !okP {
		return nil, trustErr("TAMPER_DETECTED", "bad lockfile", nil)
	}
	apps, presets := map[string]any{}, map[string]any{}
	for name, entryRaw := range rawApps {
		an, err := trustID(name, "app", "TAMPER_DETECTED")
		if err != nil {
			return nil, err
		}
		em, ok := entryRaw.(map[string]any)
		av, okV := asIntStrict(em["api_version"])
		kd := strVal(em["kind"])
		fMap, okF := em["files"].(map[string]any)
		if !ok || !okV || av != 1 || (kd != "artifact" && kd != "script" && kd != "presets" && kd != "skill") || !okF {
			return nil, trustErr("TAMPER_DETECTED", "bad app:"+an, nil)
		}
		files := map[string]any{}
		for r, h := range fMap {
			rr, err := trustRel(r, an)
			if err != nil {
				return nil, err
			}
			hh, err := trustHex64(h, an+"/"+rr)
			if err != nil {
				return nil, err
			}
			files[rr] = hh
		}
		ep := strVal(em["entrypoint"])
		if kd == "skill" && ep != "" {
			return nil, trustErr("TAMPER_DETECTED", "skill app cannot have entrypoint:"+an, nil)
		}
		if ep != "" {
			if _, err := trustRel(ep, an); err != nil {
				return nil, err
			}
		}
		appEnt := map[string]any{
			"version": strVal(em["version"]), "source": strVal(em["source"]), "source_url": strVal(em["source_url"]),
			"platform": strVal(em["platform"]), "installed_at": strVal(em["installed_at"]),
			"api_version": 1, "kind": kd, "entrypoint": ep, "files": files,
		}
		if err := validateAppRevision(an, kd, em, appEnt); err != nil {
			return nil, err
		}
		apps[an] = appEnt
	}
	for key, pmRaw := range rawPresets {
		pm, ok := pmRaw.(map[string]any)
		if !ok || !strings.Contains(key, "/") {
			return nil, trustErr("TAMPER_DETECTED", fmt.Sprintf("bad preset:%q", key), nil)
		}
		parts := strings.SplitN(key, "/", 2)
		cp, err := trustID(parts[0], "provider", "TAMPER_DETECTED")
		if err != nil {
			return nil, err
		}
		pn, err := trustID(parts[1], "preset", "TAMPER_DETECTED")
		if err != nil {
			return nil, err
		}
		rp, err := trustRel(pm["path"], key)
		if err != nil {
			return nil, err
		}
		sh, err := trustHex64(pm["sha256"], key)
		if err != nil {
			return nil, err
		}
		ent := map[string]any{
			"version": strVal(pm["version"]), "source": strVal(pm["source"]),
			"path": rp, "sha256": sh, "installed_at": strVal(pm["installed_at"]),
		}
		if srcURL := strVal(pm["source_url"]); srcURL != "" {
			ent["source_url"] = srcURL
		}
		if dg, ok := pm["default_global"].(bool); ok && dg {
			ent["default_global"] = true
		}
		if pt := strVal(pm["preset_type"]); pt != "" {
			ent["preset_type"] = pt
		}
		if fl := strVal(pm["folder"]); fl != "" {
			ent["folder"] = fl
		}
		if err := validatePresetRevision(cp, pn, key, rp, pm, ent); err != nil {
			return nil, err
		}
		if rawFiles, hasFiles := pm["files"]; hasFiles && rawFiles != nil {
			fMap, okF := rawFiles.(map[string]any)
			if !okF || !strings.HasSuffix(rp, "/preset.json") {
				return nil, trustErr("TAMPER_DETECTED", fmt.Sprintf("bad preset files:%q", key), nil)
			}
			files := map[string]any{}
			for r, h := range fMap {
				rr, err := trustRel(r, key)
				if err != nil {
					return nil, err
				}
				hh, err := trustHex64(h, key+"/"+rr)
				if err != nil {
					return nil, err
				}
				files[rr] = hh
			}
			if strVal(files["preset.json"]) != sh {
				return nil, trustErr("TAMPER_DETECTED", fmt.Sprintf("preset sha256 mismatch:%q", key), nil)
			}
			ent["files"] = files
		}
		presets[cp+"/"+pn] = ent
	}
	return map[string]any{"schema": 1, "apps": apps, "presets": presets}, nil
}

// ReadAppsLock reads and validates apps.lock.json under homeDir.
func ReadAppsLock(homeDir string) (map[string]any, error) {
	p := AppsLockPath(homeDir)
	addHint := func(err error) error {
		var te *TrustError
		if errors.As(err, &te) && (te.Code == "TAMPER_DETECTED" || te.Code == "BLOCKED_INFRA") {
			return trustErr(te.Code, withHint(te.Message, "Run 'delivery-gate setup'."), err)
		}
		return err
	}
	if err := trustNoSym(p); err != nil {
		return nil, addHint(err)
	}
	if !pathExists(p) {
		return map[string]any{"schema": 1, "apps": map[string]any{}, "presets": map[string]any{}}, nil
	}
	if err := AssertTrustedPath(p, homeDir, true, nil); err != nil {
		return nil, addHint(err)
	}
	var b []byte
	var err error
	for i := 0; i < 5; i++ {
		b, err = os.ReadFile(p)
		if err == nil || !isFileLockError(err) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		return nil, addHint(trustErr("TAMPER_DETECTED", fmt.Sprintf("bad apps.lock.json:%v", err), err))
	}
	var raw any
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, addHint(trustErr("TAMPER_DETECTED", fmt.Sprintf("bad apps.lock.json:%v", err), err))
	}
	val, err := validateLock(raw)
	if err != nil {
		return nil, addHint(err)
	}
	return val, nil
}

// WriteAppsLock validates and atomically writes apps.lock.json under the lockfile mutex with mode 0444.
func WriteAppsLock(homeDir string, lockData map[string]any) (string, error) {
	val, err := validateLock(lockData)
	if err != nil {
		return "", err
	}
	var out string
	err = withLockfileMutex(homeDir, func() error {
		var werr error
		out, werr = atomicWriteJSON(AppsLockPath(homeDir), val, 0o444)
		return werr
	})
	return out, err
}

// UpdateAppsLock atomically reads, mutates, validates, and persists apps.lock.json.
func UpdateAppsLock(homeDir string, mutator func(map[string]any) error) (map[string]any, error) {
	var val map[string]any
	err := withLockfileMutex(homeDir, func() error {
		data, err := ReadAppsLock(homeDir)
		if err != nil {
			return err
		}
		prev := deepCloneMap(data)
		if err := mutator(data); err != nil {
			return err
		}
		val, err = validateLock(data)
		if err != nil {
			return err
		}
		if err := verifyNewRevisionTargets(homeDir, prev, val); err != nil {
			return err
		}
		_, err = atomicWriteJSON(AppsLockPath(homeDir), val, 0o444)
		return err
	})
	return val, err
}

// ResolvePresetPath resolves a provider/name preset identifier to its canonical key and path under homeDir.
func ResolvePresetPath(homeDir, provider, name string, sources []map[string]any) (string, string, error) {
	c, err := trustID(provider, "provider", "TRUST_ERROR")
	if err != nil {
		return "", "", err
	}
	pn, err := trustID(name, "preset", "TRUST_ERROR")
	if err != nil {
		return "", "", err
	}
	existsOrLink := func(p string) bool { return pathExists(p) || core.IsPathLink(p) }
	resolvePair := func(dirFile, flatFile string) (string, error) {
		hasDir, hasFlat := existsOrLink(dirFile), existsOrLink(flatFile)
		if hasDir && hasFlat {
			return "", trustErr("TAMPER_DETECTED", fmt.Sprintf("ambiguous preset:%s/%s", c, pn), nil)
		}
		if hasDir {
			return dirFile, nil
		}
		return flatFile, nil
	}
	dirFile := filepath.Join(homeDir, "presets", c, pn, "preset.json")
	flatFile := filepath.Join(homeDir, "presets", c, pn+".json")
	if c == "official" || c == "local" {
		p, err := resolvePair(dirFile, flatFile)
		return c + "/" + pn, p, err
	}
	if sources == nil {
		if sources, err = LoadSources(homeDir); err != nil {
			return "", "", err
		}
	}
	srcs := map[string]bool{}
	for _, s := range sources {
		if nm := strVal(s["name"]); nm != "" {
			srcs[nm] = true
		}
	}
	if srcs[c] || existsOrLink(dirFile) || existsOrLink(flatFile) {
		p, err := resolvePair(dirFile, flatFile)
		return c + "/" + pn, p, err
	}
	appDirFile := filepath.Join(homeDir, "apps", c, "presets", pn, "preset.json")
	appFlatFile := filepath.Join(homeDir, "apps", c, "presets", pn+".json")
	if existsOrLink(appDirFile) || existsOrLink(appFlatFile) || pathExists(filepath.Join(homeDir, "apps", c)) {
		p, err := resolvePair(appDirFile, appFlatFile)
		return c + "/" + pn, p, err
	}
	return c + "/" + pn, flatFile, nil
}

// VerifyInstalledApp verifies every file and manifest digest of an installed app against apps.lock.json.
func VerifyInstalledApp(homeDir, appName string, lockData map[string]any) (map[string]any, error) {
	an, err := trustID(appName, "app", "TRUST_ERROR")
	if err != nil {
		return nil, err
	}
	src := ""
	wrap := func(err error) error {
		var te *TrustError
		if errors.As(err, &te) && (te.Code == "TAMPER_DETECTED" || te.Code == "BLOCKED_INFRA") {
			hint := RecoveryHintForApp(an, src)
			if te.Code == "BLOCKED_INFRA" && src == "" {
				hint = "Run 'delivery-gate setup'."
			}
			return trustErr(te.Code, withHint(te.Message, hint), err)
		}
		return err
	}
	if err := trustNoSym(homeDir); err != nil {
		return nil, wrap(err)
	}
	if pathExists(homeDir) {
		if err := AssertTrustedPath(homeDir, homeDir, true, nil); err != nil {
			return nil, wrap(err)
		}
	}
	var data map[string]any
	if lockData != nil {
		data, err = validateLock(lockData)
	} else {
		data, err = ReadAppsLock(homeDir)
	}
	if err != nil {
		return nil, wrap(err)
	}
	ent, ok := data["apps"].(map[string]any)[an].(map[string]any)
	if !ok {
		return nil, wrap(trustErr("BLOCKED_INFRA", fmt.Sprintf("unlocked app:%q", an), nil))
	}
	src = strVal(ent["source"])
	ad := resolveAppDirFromEntry(homeDir, an, ent)
	if err := trustNoSym(ad); err != nil {
		return nil, wrap(err)
	}
	exp := ent["files"].(map[string]any)
	if strVal(ent["kind"]) == "presets" && len(exp) == 0 && !pathExists(ad) {
		return deepCloneMap(ent), nil
	}
	st, err := os.Stat(ad)
	if err != nil || !st.IsDir() {
		return nil, wrap(trustErr("TAMPER_DETECTED", "missing app:"+ad, err))
	}
	ancCache := map[string]bool{}
	if err := AssertTrustedPath(ad, homeDir, true, ancCache); err != nil {
		return nil, wrap(err)
	}
	act := map[string]string{}
	walkErr := filepath.WalkDir(ad, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return trustErr("TAMPER_DETECTED", "walk:"+p, werr)
		}
		if d.IsDir() {
			if p != ad && core.IsPathLink(p) {
				return trustErr("TAMPER_DETECTED", "symlink:"+p, nil)
			}
			return AssertTrustedPath(p, homeDir, false, ancCache)
		}
		if trustIgnoredMeta[d.Name()] {
			if core.IsPathLink(p) {
				return trustErr("TAMPER_DETECTED", "symlink:"+p, nil)
			}
			return nil
		}
		if err := AssertTrustedPath(p, homeDir, false, ancCache); err != nil {
			return err
		}
		rel, err := filepath.Rel(ad, p)
		if err != nil {
			return trustErr("TAMPER_DETECTED", "rel:"+p, err)
		}
		act[filepath.ToSlash(rel)] = p
		return nil
	})
	if walkErr != nil {
		return nil, wrap(walkErr)
	}
	if len(act) != len(exp) {
		return nil, wrap(trustErr("TAMPER_DETECTED", "app file mismatch:"+an, nil))
	}
	for rel, sh := range exp {
		fp, ok := act[rel]
		if !ok {
			return nil, wrap(trustErr("TAMPER_DETECTED", "app file mismatch:"+an, nil))
		}
		got, err := SHA256File(fp)
		if err != nil || got != strVal(sh) {
			return nil, wrap(trustErr("TAMPER_DETECTED", "sha256 mismatch:"+an+"/"+rel, err))
		}
	}
	if mp := filepath.Join(ad, "app.json"); pathExists(mp) {
		b, err := os.ReadFile(mp)
		if err != nil {
			return nil, wrap(trustErr("TAMPER_DETECTED", fmt.Sprintf("bad app.json:%s:%v", an, err), err))
		}
		var raw any
		if err := json.Unmarshal(b, &raw); err != nil {
			return nil, wrap(trustErr("TAMPER_DETECTED", fmt.Sprintf("bad app.json:%s:%v", an, err), err))
		}
		mf, err := ValidateAppManifest(raw, an)
		if err != nil {
			return nil, wrap(err)
		}
		if strVal(ent["kind"]) == "skill" || isPureSkillManifest(mf) {
			if err := ValidateSkillTree(ad); err != nil {
				return nil, wrap(err)
			}
		}
		if mfFiles, ok := mf["files"].(map[string]any); ok {
			for _, doc := range trustDocFiles {
				if rawHash, has := mfFiles[doc]; has {
					dsh, err := trustHex64(rawHash, an+"/"+doc)
					if err != nil {
						return nil, wrap(err)
					}
					fp, ok := act[doc]
					got, gerr := SHA256File(fp)
					if !ok || strVal(exp[doc]) != dsh || gerr != nil || got != dsh {
						return nil, wrap(trustErr("TAMPER_DETECTED", "sha256 mismatch:"+an+"/"+doc, gerr))
					}
				}
			}
		}
	}
	return deepCloneMap(ent), nil
}

// LoadVerifiedAppManifest verifies an installed app and returns its validated app.json manifest.
func LoadVerifiedAppManifest(homeDir, appName string, lockData map[string]any) (map[string]any, error) {
	an, err := trustID(appName, "app", "TRUST_ERROR")
	if err != nil {
		return nil, err
	}
	ent, err := VerifyInstalledApp(homeDir, an, lockData)
	if err != nil {
		return nil, err
	}
	mp := filepath.Join(resolveAppDirFromEntry(homeDir, an, ent), "app.json")
	if !pathExists(mp) {
		return map[string]any{}, nil
	}
	rawBytes, err := os.ReadFile(mp)
	if err != nil {
		return nil, trustErr("TAMPER_DETECTED", withHint(fmt.Sprintf("bad app.json:%s:%v", an, err), RecoveryHintForApp(an, strVal(ent["source"]))), err)
	}
	var raw any
	if err := json.Unmarshal(rawBytes, &raw); err != nil {
		return nil, trustErr("TAMPER_DETECTED", withHint(fmt.Sprintf("bad app.json:%s:%v", an, err), RecoveryHintForApp(an, strVal(ent["source"]))), err)
	}
	return ValidateAppManifest(raw, an)
}

// VerifyInstalledPreset verifies an installed preset file (flat or directory) against apps.lock.json.
func VerifyInstalledPreset(homeDir, provider, name string, lockData map[string]any, sources []map[string]any) (string, error) {
	return verifyPresetLocked(homeDir, provider, name, lockData, sources, false)
}

func verifyPresetLocked(homeDir, provider, name string, lockData map[string]any, sources []map[string]any, snapshotFirst bool) (string, error) {
	wrap := func(err error) error {
		var te *TrustError
		if errors.As(err, &te) && (te.Code == "TAMPER_DETECTED" || te.Code == "BLOCKED_INFRA") {
			return trustErr(te.Code, withHint(te.Message, RecoveryHintForPreset(provider, name)), err)
		}
		return err
	}
	var data map[string]any
	var err error
	if lockData != nil {
		data, err = validateLock(lockData)
	} else {
		data, err = ReadAppsLock(homeDir)
	}
	if err != nil {
		return "", wrap(err)
	}
	cp, err := trustID(provider, "provider", "TRUST_ERROR")
	if err != nil {
		return "", wrap(err)
	}
	pn, err := trustID(name, "preset", "TRUST_ERROR")
	if err != nil {
		return "", wrap(err)
	}
	key := cp + "/" + pn
	ent, ok := data["presets"].(map[string]any)[key].(map[string]any)
	if !ok {
		return "", wrap(trustErr("BLOCKED_INFRA", fmt.Sprintf("unlocked preset:%q", key), nil))
	}
	var p string
	if snapshotFirst || strVal(ent["revision"]) != "" {
		p = filepath.Join(homeDir, filepath.FromSlash(strVal(ent["path"])))
	} else {
		_, p, err = ResolvePresetPath(homeDir, cp, pn, sources)
		if err != nil {
			return "", wrap(err)
		}
	}
	if err := trustNoSym(p); err != nil {
		return "", wrap(err)
	}
	if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() {
		return "", wrap(trustErr("TAMPER_DETECTED", "missing preset:"+p, err))
	}
	if err := AssertTrustedPath(p, homeDir, true, nil); err != nil {
		return "", wrap(err)
	}
	if resolveAbs(p) != resolveAbs(filepath.Join(homeDir, filepath.FromSlash(strVal(ent["path"])))) {
		return "", wrap(trustErr("TAMPER_DETECTED", "preset path mismatch:"+key, nil))
	}
	got, err := SHA256File(p)
	if err != nil || got != strVal(ent["sha256"]) {
		return "", wrap(trustErr("TAMPER_DETECTED", "sha256 mismatch:"+key, err))
	}
	if exp, hasFiles := ent["files"].(map[string]any); hasFiles {
		if !strings.HasSuffix(strVal(ent["path"]), "/preset.json") || strVal(exp["preset.json"]) != strVal(ent["sha256"]) {
			return "", wrap(trustErr("TAMPER_DETECTED", "bad preset files:"+key, nil))
		}
		pd, ancCache := filepath.Dir(p), map[string]bool{}
		if err := trustNoSym(pd); err != nil {
			return "", wrap(err)
		}
		if err := AssertTrustedPath(pd, homeDir, true, ancCache); err != nil {
			return "", wrap(err)
		}
		act := map[string]string{}
		if walkErr := filepath.WalkDir(pd, func(wp string, d os.DirEntry, werr error) error {
			if werr != nil {
				return trustErr("TAMPER_DETECTED", "walk:"+wp, werr)
			}
			if wp != pd && core.IsPathLink(wp) {
				return trustErr("TAMPER_DETECTED", "symlink:"+wp, nil)
			}
			if d.IsDir() {
				return AssertTrustedPath(wp, homeDir, false, ancCache)
			}
			if trustIgnoredMeta[d.Name()] {
				return nil
			}
			if !d.Type().IsRegular() {
				return trustErr("TAMPER_DETECTED", "non-regular file:"+wp, nil)
			}
			if err := AssertTrustedPath(wp, homeDir, false, ancCache); err != nil {
				return err
			}
			rel, err := filepath.Rel(pd, wp)
			if err != nil {
				return trustErr("TAMPER_DETECTED", "rel:"+wp, err)
			}
			act[filepath.ToSlash(rel)] = wp
			return nil
		}); walkErr != nil {
			return "", wrap(walkErr)
		}
		if len(act) != len(exp) {
			return "", wrap(trustErr("TAMPER_DETECTED", "preset file mismatch:"+key, nil))
		}
		for rel, sh := range exp {
			fp, ok := act[rel]
			if fgot, ferr := SHA256File(fp); !ok || ferr != nil || fgot != strVal(sh) {
				return "", wrap(trustErr("TAMPER_DETECTED", "sha256 mismatch:"+key+"/"+rel, ferr))
			}
		}
	}
	return p, nil
}

// LoadVerifiedPreset verifies an installed preset and returns its parsed JSON object.
func LoadVerifiedPreset(homeDir, provider, name string, lockData map[string]any, sources []map[string]any) (map[string]any, error) {
	p, err := VerifyInstalledPreset(homeDir, provider, name, lockData, sources)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, trustErr("TAMPER_DETECTED", withHint(fmt.Sprintf("bad preset:%s/%s:%v", provider, name, err), RecoveryHintForPreset(provider, name)), err)
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil || raw == nil {
		return nil, trustErr("TAMPER_DETECTED", withHint(fmt.Sprintf("bad preset:%s/%s", provider, name), RecoveryHintForPreset(provider, name)), err)
	}
	return raw, nil
}
