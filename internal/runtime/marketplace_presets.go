package runtime

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hanzhad/delivery-gate/internal/core"
)

// InstalledPresetInfo summarizes a locked preset entry from apps.lock.json.
type InstalledPresetInfo struct {
	Ref, Version, Source, Path, SHA256, InstalledAt string
	PresetType, Folder                              string
}

// UpdatePresetsOptions configures UpdatePresets behavior.
type UpdatePresetsOptions struct {
	Ref, SourceName string
	CurrentVersion  string
	Net             MarketplaceNet
}

// UpdatePresetsResult summarizes updated, removed, and skipped incompatible presets.
type UpdatePresetsResult struct {
	UpdatedPresets      []InstalledPresetInfo `json:"updated_presets"`
	RemovedPresets      []string              `json:"removed_presets,omitempty"`
	SkippedIncompatible []IncompatibleApp     `json:"skipped_incompatible,omitempty"`
}

// InstallPresetOptions configures InstallPreset behavior.
type InstallPresetOptions struct {
	SourceName     string
	CurrentVersion string
	Net            MarketplaceNet
}

// InstallPresetResult summarizes a preset installation, nested presets, installed apps, and skipped incompatible apps.
type InstallPresetResult struct {
	Preset              InstalledPresetInfo   `json:"preset"`
	InstalledPresets    []InstalledPresetInfo `json:"installed_presets"`
	InstalledApps       []string              `json:"installed_apps"`
	SkippedIncompatible []IncompatibleApp     `json:"skipped_incompatible"`
}

func validatePresetData(data map[string]any) error {
	if data == nil {
		return mktErr("CONFIG_ERROR", "invalid preset keys", nil)
	}
	if _, hasPR := data["pr_gate_required"]; hasPR {
		return mktErr("CONFIG_ERROR", "pr_gate_required was removed in config v4; enable/override specific apps instead", nil)
	}
	for k := range data {
		if core.PresetForbiddenKeys[k] || !core.PresetKeys[k] {
			return mktErr("CONFIG_ERROR", "invalid preset keys", nil)
		}
	}
	if rawVer, has := data["version"]; has && rawVer != nil {
		ver, ok := asIntStrict(rawVer)
		if !ok || !slices.Contains(core.SupportedVersions[:], ver) {
			return mktErr("CONFIG_ERROR", "unsupported preset version", nil)
		}
	}
	if err := core.WalkUntrusted(data, "preset", "CONFIG_ERROR", false); err != nil {
		return mktErr("CONFIG_ERROR", err.Error(), err)
	}
	if err := core.ValidatePresetUntrustedFields(data, "CONFIG_ERROR", nil); err != nil {
		return mktErr("CONFIG_ERROR", err.Error(), err)
	}
	return nil
}

func validatePresetAgentsMD(raw []byte, label string) error {
	switch {
	case !utf8.Valid(raw):
		return mktErr("CONFIG_ERROR", "non-UTF-8 AGENTS.md:"+label, nil)
	case bytes.Contains(raw, []byte("\r")):
		return mktErr("CONFIG_ERROR", "CRLF line endings in AGENTS.md:"+label, nil)
	case len(bytes.TrimSpace(raw)) == 0:
		return mktErr("CONFIG_ERROR", "empty AGENTS.md:"+label, nil)
	}
	return nil
}

func writeReadonlyAndHash(dst string, data []byte) (string, error) {
	if err := os.WriteFile(dst, data, 0o444); err != nil {
		return "", err
	}
	_ = SetReadonly(dst, false)
	sh, err := SHA256File(dst)
	if err != nil {
		return "", mktFromTrust(err)
	}
	return sh, nil
}

func removePresetTarget(p string, isDir bool) error {
	if core.IsPathLink(p) {
		return os.Remove(p)
	}
	if !pathExists(p) {
		return nil
	}
	if isDir {
		_ = ClearReadonlyTree(p)
		return os.RemoveAll(p)
	}
	_ = ClearReadonly(p)
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func commitPresetInstall(homeDir, prov, pn, version, source string, presetRaw, agentsRaw []byte, dirLayout, defaultGlobal bool) (InstalledPresetInfo, error) {
	provDir := filepath.Join(homeDir, "presets", prov)
	if err := trustNoSym(provDir); err != nil {
		return InstalledPresetInfo{}, mktFromTrust(err)
	}
	if err := os.MkdirAll(provDir, 0o700); err != nil {
		return InstalledPresetInfo{}, err
	}
	ref, now := prov+"/"+pn, time.Now().UTC().Format(time.RFC3339)
	flatDst, dirDst := filepath.Join(provDir, pn+".json"), filepath.Join(provDir, pn)

	var rel, sh, stagePath string
	var filesMap map[string]any
	cleanupStage := true
	defer func() {
		if cleanupStage && stagePath != "" {
			_ = ClearReadonlyTree(stagePath)
			_ = os.RemoveAll(stagePath)
		}
	}()

	if dirLayout {
		var err error
		if stagePath, err = os.MkdirTemp(provDir, ".tmp-"+pn+"-*"); err != nil {
			return InstalledPresetInfo{}, err
		}
		if sh, err = writeReadonlyAndHash(filepath.Join(stagePath, "preset.json"), presetRaw); err != nil {
			return InstalledPresetInfo{}, err
		}
		filesMap = map[string]any{"preset.json": sh}
		if len(agentsRaw) > 0 {
			aSH, err := writeReadonlyAndHash(filepath.Join(stagePath, "AGENTS.md"), agentsRaw)
			if err != nil {
				return InstalledPresetInfo{}, err
			}
			filesMap["AGENTS.md"] = aSH
		}
		rel = fmt.Sprintf("presets/%s/%s/preset.json", prov, pn)
	} else {
		tmp, err := os.CreateTemp(provDir, ".tmp-"+pn+"-*")
		if err != nil {
			return InstalledPresetInfo{}, err
		}
		stagePath = tmp.Name()
		_, wErr := tmp.Write(presetRaw)
		sErr := tmp.Sync()
		cErr := tmp.Close()
		if err := firstErr(wErr, firstErr(sErr, cErr)); err != nil {
			return InstalledPresetInfo{}, err
		}
		_ = SetReadonly(stagePath, false)
		if sh, err = SHA256File(stagePath); err != nil {
			return InstalledPresetInfo{}, mktFromTrust(err)
		}
		rel = fmt.Sprintf("presets/%s/%s.json", prov, pn)
	}

	var presetMeta map[string]any
	_ = json.Unmarshal(presetRaw, &presetMeta)
	presetType := strVal(presetMeta["preset_type"])
	folder := strVal(presetMeta["folder"])
	ent := map[string]any{"version": version, "source": source, "path": rel, "sha256": sh, "installed_at": now}
	if defaultGlobal {
		ent["default_global"] = true
	}
	if presetType != "" {
		ent["preset_type"] = presetType
	}
	if folder != "" {
		ent["folder"] = folder
	}
	if filesMap != nil {
		ent["files"] = filesMap
	}
	if _, err := UpdateAppsLock(homeDir, func(d map[string]any) error {
		dst, opp, oppIsDir := flatDst, dirDst, true
		if dirLayout {
			dst, opp, oppIsDir = dirDst, flatDst, false
		}
		if err := trustNoSym(dst); err != nil {
			return err
		}
		if dirLayout {
			if err := removePresetTarget(dst, true); err != nil {
				return err
			}
		} else {
			_ = ClearReadonly(dst)
		}
		if err := os.Rename(stagePath, dst); err != nil {
			return err
		}
		cleanupStage = false
		if !dirLayout {
			_ = SetReadonly(dst, false)
		}
		if err := removePresetTarget(opp, oppIsDir); err != nil {
			return err
		}
		d["presets"].(map[string]any)[ref] = ent
		return nil
	}); err != nil {
		return InstalledPresetInfo{}, mktFromTrust(err)
	}
	return InstalledPresetInfo{
		Ref: ref, Version: version, Source: source, Path: rel, SHA256: sh, InstalledAt: now,
		PresetType: presetType, Folder: folder,
	}, nil
}

func installPresetFromMeta(homeDir, prov, pn string, meta, src map[string]any, netCfg MarketplaceNet) (InstalledPresetInfo, error) {
	if rawType, has := meta["preset_type"]; has && rawType != nil {
		pt, err := core.ValidatePresetType(rawType, "CONFIG_ERROR")
		if err != nil {
			return InstalledPresetInfo{}, mktErr("CONFIG_ERROR", err.Error(), err)
		}
		if prov == "official" && pt == "project" {
			return InstalledPresetInfo{}, mktErr("CONFIG_ERROR", fmt.Sprintf("official preset %s/%s cannot have preset_type=project", prov, pn), nil)
		}
	}
	if rawFolder, has := meta["folder"]; has && rawFolder != nil {
		if _, err := core.ValidatePresetFolder(rawFolder, "CONFIG_ERROR"); err != nil {
			return InstalledPresetInfo{}, mktErr("CONFIG_ERROR", err.Error(), err)
		}
	}
	pURL := firstNonEmptyRT(strVal(meta["url"]), "presets/"+pn+".json")
	raw, err := fetchRefBytes(src, pURL, netCfg)
	if err != nil {
		return InstalledPresetInfo{}, err
	}
	if _, err := verifyDataSHA256(raw, meta["sha256"], prov+"/"+pn); err != nil {
		return InstalledPresetInfo{}, err
	}
	parsed, err := parseJSONObject(raw, "preset", "TAMPER_DETECTED")
	if err != nil {
		return InstalledPresetInfo{}, err
	}
	if err := validatePresetData(parsed); err != nil {
		return InstalledPresetInfo{}, err
	}
	if prov == "official" && strVal(parsed["preset_type"]) == "project" {
		return InstalledPresetInfo{}, mktErr("CONFIG_ERROR", fmt.Sprintf("official preset %s/%s cannot have preset_type=project", prov, pn), nil)
	}
	agentsURL := strings.TrimSpace(strVal(meta["agents_md_url"]))
	agentsSHA := strings.TrimSpace(strVal(meta["agents_md_sha256"]))
	if (agentsURL == "") != (agentsSHA == "") {
		return InstalledPresetInfo{}, mktErr("TAMPER_DETECTED", "incomplete agents_md metadata:"+prov+"/"+pn, nil)
	}
	var agentsRaw []byte
	if agentsURL != "" {
		agentsRaw, err = fetchRefBytes(src, agentsURL, netCfg)
		if err != nil {
			return InstalledPresetInfo{}, err
		}
		if _, err := verifyDataSHA256(agentsRaw, agentsSHA, prov+"/"+pn+"/AGENTS.md"); err != nil {
			return InstalledPresetInfo{}, err
		}
		if err := validatePresetAgentsMD(agentsRaw, prov+"/"+pn); err != nil {
			return InstalledPresetInfo{}, err
		}
	}
	dirLayout := len(agentsRaw) > 0 || strings.HasSuffix(pURL, "/preset.json")
	defaultGlobal, _ := meta["default_global"].(bool)
	return commitPresetInstall(homeDir, prov, pn, strVal(meta["version"]), prov, raw, agentsRaw, dirLayout, defaultGlobal)
}

// ImportLocalPreset validates and imports a local preset file or directory into homeDir under local/<name>.
func ImportLocalPreset(homeDir, srcPath, name string) (InstalledPresetInfo, error) {
	if core.IsPathLink(srcPath) {
		return InstalledPresetInfo{}, mktErr("NOT_FOUND", "missing:"+srcPath, nil)
	}
	st, err := os.Stat(srcPath)
	if err != nil {
		return InstalledPresetInfo{}, mktErr("NOT_FOUND", "missing:"+srcPath, err)
	}
	var rawBytes, agentsRaw []byte
	dirLayout := false
	defaultName := ""
	if st.IsDir() {
		dirLayout = true
		defaultName = filepath.Base(filepath.Clean(srcPath))
		entries, err := os.ReadDir(srcPath)
		if err != nil {
			return InstalledPresetInfo{}, mktErr("CONFIG_ERROR", fmt.Sprintf("read preset dir:%v", err), err)
		}
		hasPresetJSON := false
		for _, entry := range entries {
			ep := filepath.Join(srcPath, entry.Name())
			if core.IsPathLink(ep) {
				return InstalledPresetInfo{}, mktErr("TAMPER_DETECTED", "symlink:"+ep, nil)
			}
			if trustIgnoredMeta[entry.Name()] && !entry.IsDir() {
				continue
			}
			if entry.IsDir() || !entry.Type().IsRegular() {
				return InstalledPresetInfo{}, mktErr("CONFIG_ERROR", "unexpected entry in preset dir:"+entry.Name(), nil)
			}
			switch entry.Name() {
			case "preset.json":
				hasPresetJSON = true
				if rawBytes, err = os.ReadFile(ep); err != nil {
					return InstalledPresetInfo{}, mktErr("CONFIG_ERROR", fmt.Sprintf("bad JSON:%v", err), err)
				}
			case "AGENTS.md":
				if agentsRaw, err = os.ReadFile(ep); err != nil {
					return InstalledPresetInfo{}, mktErr("CONFIG_ERROR", fmt.Sprintf("read AGENTS.md:%v", err), err)
				}
				if err := validatePresetAgentsMD(agentsRaw, srcPath); err != nil {
					return InstalledPresetInfo{}, err
				}
			default:
				return InstalledPresetInfo{}, mktErr("CONFIG_ERROR", "unexpected file in preset dir:"+entry.Name(), nil)
			}
		}
		if !hasPresetJSON {
			return InstalledPresetInfo{}, mktErr("NOT_FOUND", "missing preset.json:"+srcPath, nil)
		}
	} else if st.Mode().IsRegular() {
		defaultName = strings.TrimSuffix(filepath.Base(srcPath), filepath.Ext(srcPath))
		rawBytes, err = os.ReadFile(srcPath)
		if err != nil {
			return InstalledPresetInfo{}, mktErr("CONFIG_ERROR", fmt.Sprintf("bad JSON:%v", err), err)
		}
	} else {
		return InstalledPresetInfo{}, mktErr("NOT_FOUND", "missing:"+srcPath, nil)
	}
	data, err := parseJSONObject(rawBytes, "JSON", "CONFIG_ERROR")
	if err != nil {
		return InstalledPresetInfo{}, err
	}
	if err := validatePresetData(data); err != nil {
		return InstalledPresetInfo{}, err
	}
	pn, err := trustID(firstNonEmptyRT(strings.TrimSpace(name), defaultName), "preset", "CONFIG_ERROR")
	if err != nil {
		return InstalledPresetInfo{}, mktFromTrust(err)
	}
	canonical, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return InstalledPresetInfo{}, err
	}
	canonical = append(canonical, '\n')
	return commitPresetInstall(homeDir, "local", pn, "local", "local", canonical, agentsRaw, dirLayout, false)
}

func checkPresetAppsCompat(source string, meta, idx map[string]any, currentVer string) []IncompatibleApp {
	reqs, ok := meta["requires_apps"].([]any)
	if !ok || len(reqs) == 0 {
		return nil
	}
	var incompat []IncompatibleApp
	for _, item := range reqs {
		appName := strings.TrimSpace(strVal(item))
		if appName == "" {
			continue
		}
		canon, im, found := lookupIndexApp(idx, appName)
		if !found {
			continue
		}
		if compat, info := checkCatalogAppCompat(canon, source, im, currentVer); !compat {
			incompat = append(incompat, info)
		}
	}
	return incompat
}

// UpdatePresets fetches, verifies, and updates remote presets from official or configured sources.
func UpdatePresets(homeDir string, opts UpdatePresetsOptions) (UpdatePresetsResult, error) {
	currentVer := firstNonEmptyRT(strings.TrimSpace(opts.CurrentVersion), Version)
	lock, err := ReadAppsLock(homeDir)
	if err != nil {
		return UpdatePresetsResult{}, mktFromTrust(err)
	}
	sources, err := LoadSources(homeDir)
	if err != nil {
		return UpdatePresetsResult{}, mktFromTrust(err)
	}
	sm := map[string]map[string]any{}
	connected := map[string]bool{"official": true}
	for _, s := range sources {
		if nm := strVal(s["name"]); nm != "" {
			sm[nm] = s
			connected[nm] = true
		}
	}
	sn := strings.TrimSpace(opts.SourceName)
	if sn != "" {
		if sn == "local" {
			return UpdatePresetsResult{}, mktErr("CONFIG_ERROR", "local presets must be updated via 'delivery-gate preset import'", nil)
		}
		if sn != "official" && sm[sn] == nil {
			return UpdatePresetsResult{}, mktErr("NOT_FOUND", "unknown source:"+opts.SourceName, nil)
		}
	}
	presetsMap, _ := lock["presets"].(map[string]any)
	type target struct{ prov, pn string }
	var targets []target
	ref := strings.TrimSpace(opts.Ref)
	if ref == "" {
		for _, k := range slices.Sorted(maps.Keys(presetsMap)) {
			parts := strings.SplitN(k, "/", 2)
			if len(parts) != 2 || !connected[parts[0]] || (sn != "" && parts[0] != sn) {
				continue
			}
			targets = append(targets, target{prov: parts[0], pn: parts[1]})
		}
	} else {
		var prov, pn string
		if strings.Contains(ref, "/") {
			parts := strings.SplitN(ref, "/", 2)
			if prov, err = trustID(parts[0], "provider", "CONFIG_ERROR"); err != nil {
				return UpdatePresetsResult{}, mktFromTrust(err)
			}
			if pn, err = trustID(parts[1], "preset", "CONFIG_ERROR"); err != nil {
				return UpdatePresetsResult{}, mktFromTrust(err)
			}
			if sn != "" && prov != sn {
				return UpdatePresetsResult{}, mktErr("CONFIG_ERROR", fmt.Sprintf("source mismatch:%s != %s", prov, sn), nil)
			}
		} else {
			if pn, err = trustID(ref, "preset", "CONFIG_ERROR"); err != nil {
				return UpdatePresetsResult{}, mktFromTrust(err)
			}
			if sn != "" {
				prov = sn
			} else {
				var matches []string
				for k := range presetsMap {
					parts := strings.SplitN(k, "/", 2)
					if len(parts) == 2 && parts[1] == pn && connected[parts[0]] && !slices.Contains(matches, parts[0]) {
						matches = append(matches, parts[0])
					}
				}
				sort.Strings(matches)
				if len(matches) > 1 {
					return UpdatePresetsResult{}, mktErr("CONFIG_ERROR", fmt.Sprintf("ambiguous preset '%s' across sources: %s; pass --source", pn, strings.Join(matches, ", ")), nil)
				}
				if len(matches) == 1 {
					prov = matches[0]
				} else {
					prov = "official"
				}
			}
		}
		if prov == "local" {
			return UpdatePresetsResult{}, mktErr("CONFIG_ERROR", fmt.Sprintf("local preset '%s/%s' must be updated via 'delivery-gate preset import'", prov, pn), nil)
		}
		if !connected[prov] {
			return UpdatePresetsResult{}, mktErr("NOT_FOUND", "unknown source:"+prov, nil)
		}
		targets = append(targets, target{prov: prov, pn: pn})
	}

	idxCache := map[string]map[string]any{}
	type plan struct {
		prov, pn string
		pm, src  map[string]any
	}
	var plans []plan
	var removed []string
	var skippedIncompat []IncompatibleApp
	for _, t := range targets {
		var srcObj map[string]any
		if t.prov != "official" {
			srcObj = sm[t.prov]
		}
		idx, ok := idxCache[t.prov]
		if !ok {
			if idx, err = loadSourceIndex(srcObj, opts.Net); err != nil {
				return UpdatePresetsResult{}, err
			}
			idxCache[t.prov] = idx
		}
		pMap, _ := idx["presets"].(map[string]any)
		pm, ok := pMap[t.pn].(map[string]any)
		if !ok {
			if ref == "" {
				removed = append(removed, t.prov+"/"+t.pn)
				continue
			}
			return UpdatePresetsResult{}, mktErr("NOT_FOUND", fmt.Sprintf("unknown preset:%s/%s", t.prov, t.pn), nil)
		}
		if incompat := checkPresetAppsCompat(t.prov, pm, idx, currentVer); len(incompat) > 0 {
			skippedIncompat = append(skippedIncompat, incompat...)
			continue
		}
		plans = append(plans, plan{prov: t.prov, pn: t.pn, pm: maps.Clone(pm), src: srcObj})
	}
	updated := make([]InstalledPresetInfo, 0, len(plans))
	for _, pl := range plans {
		ent, err := installPresetFromMeta(homeDir, pl.prov, pl.pn, pl.pm, pl.src, opts.Net)
		if err != nil {
			return UpdatePresetsResult{}, err
		}
		updated = append(updated, ent)
	}
	return UpdatePresetsResult{
		UpdatedPresets:      updated,
		RemovedPresets:      removed,
		SkippedIncompatible: skippedIncompat,
	}, nil
}

func incompatiblePresetError(ref string, incompat []IncompatibleApp) error {
	parts := make([]string, 0, len(incompat))
	for _, inc := range incompat {
		if inc.Reason != "" {
			parts = append(parts, fmt.Sprintf("%s (%s)", inc.Name, inc.Reason))
		} else if inc.MinEngineVersion != "" {
			parts = append(parts, fmt.Sprintf("%s (requires core >= %s)", inc.Name, inc.MinEngineVersion))
		} else {
			parts = append(parts, inc.Name)
		}
	}
	return mktErr("INCOMPATIBLE", fmt.Sprintf("preset %s requires incompatible apps: %s", ref, strings.Join(parts, ", ")), nil)
}

// InstallPreset resolves and installs a preset, any missing non-local nested presets,
// and missing compatible apps required by those presets.
func InstallPreset(homeDir, ref string, opts InstallPresetOptions) (InstallPresetResult, error) {
	currentVer := firstNonEmptyRT(strings.TrimSpace(opts.CurrentVersion), Version)
	res := InstallPresetResult{
		InstalledPresets:    []InstalledPresetInfo{},
		InstalledApps:       []string{},
		SkippedIncompatible: []IncompatibleApp{},
	}

	presetsDir := filepath.Join(homeDir, "presets")
	backupDir, err := os.MkdirTemp("", "dg-install-preset-backup-*")
	if err != nil {
		return InstallPresetResult{}, err
	}
	defer func() { _ = os.RemoveAll(backupDir) }()
	presetsBackupDir := filepath.Join(backupDir, "presets")
	presetsExisted, err := backupDirContents(presetsDir, presetsBackupDir)
	if err != nil {
		return InstallPresetResult{}, err
	}
	lockPath := filepath.Join(homeDir, "apps.lock.json")
	lockBytes, lockReadErr := os.ReadFile(lockPath)
	lockExisted := lockReadErr == nil
	if lockReadErr != nil && !os.IsNotExist(lockReadErr) {
		return InstallPresetResult{}, lockReadErr
	}

	rollbackInstall := func() {
		for _, nm := range res.InstalledApps {
			appDir := filepath.Join(homeDir, "apps", nm)
			_ = ClearReadonlyTree(appDir)
			_ = os.RemoveAll(appDir)
		}
		_ = ClearReadonlyTree(presetsDir)
		_ = os.RemoveAll(presetsDir)
		if presetsExisted {
			_, _ = backupDirContents(presetsBackupDir, presetsDir)
		}
		_ = withLockfileMutex(homeDir, func() error {
			if lockExisted {
				return atomicWriteFile(lockPath, lockBytes, 0o444)
			}
			_ = os.Chmod(lockPath, 0o600)
			_ = os.Remove(lockPath)
			return nil
		})
	}

	upRes, err := UpdatePresets(homeDir, UpdatePresetsOptions{
		Ref:            ref,
		SourceName:     opts.SourceName,
		CurrentVersion: currentVer,
		Net:            opts.Net,
	})
	if err != nil {
		rollbackInstall()
		return InstallPresetResult{}, err
	}
	res.SkippedIncompatible = append(res.SkippedIncompatible, upRes.SkippedIncompatible...)
	if len(upRes.UpdatedPresets) == 0 {
		rollbackInstall()
		if len(upRes.SkippedIncompatible) > 0 {
			return InstallPresetResult{}, incompatiblePresetError(ref, upRes.SkippedIncompatible)
		}
		return InstallPresetResult{}, mktErr("NOT_FOUND", "unknown preset:"+ref, nil)
	}
	res.Preset = upRes.UpdatedPresets[0]
	res.InstalledPresets = append(res.InstalledPresets, upRes.UpdatedPresets[0])

	sources, err := LoadSources(homeDir)
	if err != nil {
		rollbackInstall()
		return InstallPresetResult{}, mktFromTrust(err)
	}
	connected := map[string]bool{"official": true}
	for _, s := range sources {
		if nm := strVal(s["name"]); nm != "" {
			connected[nm] = true
		}
	}

	visited := map[string]bool{res.Preset.Ref: true}
	var walkNested func(pRef string, depth int) error
	walkNested = func(pRef string, depth int) error {
		if depth >= core.MaxPresetDepth {
			return nil
		}
		prov, pn := splitPresetRef(pRef)
		lock, lErr := ReadAppsLock(homeDir)
		if lErr != nil {
			return mktFromTrust(lErr)
		}
		pd, pErr := LoadVerifiedPreset(homeDir, prov, pn, lock, nil)
		if pErr != nil {
			return mktFromTrust(pErr)
		}
		subPresets, ok := pd["presets"].([]any)
		if !ok {
			return nil
		}
		for _, item := range subPresets {
			pm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			subName := strings.TrimSpace(strVal(pm["name"]))
			if subName == "" {
				continue
			}
			subProv := strings.TrimSpace(strVal(pm["app"]))
			if subProv == "" {
				subProv = "local"
			}
			if subProv == "local" {
				continue
			}
			subKey := subProv + "/" + subName
			if visited[subKey] {
				continue
			}
			visited[subKey] = true
			lockPresets, _ := lock["presets"].(map[string]any)
			if _, exists := lockPresets[subKey]; !exists {
				if !connected[subProv] {
					return mktErr("NOT_FOUND", "unknown source:"+subProv, nil)
				}
				subRes, sErr := UpdatePresets(homeDir, UpdatePresetsOptions{
					Ref:            subKey,
					SourceName:     subProv,
					CurrentVersion: currentVer,
					Net:            opts.Net,
				})
				if sErr != nil {
					return sErr
				}
				res.SkippedIncompatible = append(res.SkippedIncompatible, subRes.SkippedIncompatible...)
				if len(subRes.UpdatedPresets) == 0 {
					if len(subRes.SkippedIncompatible) > 0 {
						return incompatiblePresetError(subKey, subRes.SkippedIncompatible)
					}
					return mktErr("NOT_FOUND", "unknown preset:"+subKey, nil)
				}
				res.InstalledPresets = append(res.InstalledPresets, subRes.UpdatedPresets...)
			}
			if wErr := walkNested(subKey, depth+1); wErr != nil {
				return wErr
			}
		}
		return nil
	}
	if err := walkNested(res.Preset.Ref, 0); err != nil {
		rollbackInstall()
		return InstallPresetResult{}, err
	}

	lock, err := ReadAppsLock(homeDir)
	if err != nil {
		rollbackInstall()
		return InstallPresetResult{}, mktFromTrust(err)
	}
	installedAppsMap, _ := lock["apps"].(map[string]any)

	seenApps := map[string]bool{}
	var missingApps []string
	addApp := func(nm string) {
		nm = strings.TrimSpace(nm)
		if nm == "" {
			return
		}
		if _, exists := installedAppsMap[nm]; exists || seenApps[nm] {
			return
		}
		seenApps[nm] = true
		missingApps = append(missingApps, nm)
	}
	for _, info := range res.InstalledPresets {
		prov, pn := splitPresetRef(info.Ref)
		refs, rErr := collectPresetAppRefs(homeDir, prov, pn, lock)
		if rErr == nil {
			for _, nm := range refs {
				addApp(nm)
			}
			continue
		}
		if pd, pErr := LoadVerifiedPreset(homeDir, prov, pn, lock, nil); pErr == nil {
			if reqs, ok := pd["requires_apps"].([]any); ok {
				for _, item := range reqs {
					addApp(strVal(item))
				}
			}
			if appsMap, ok := pd["apps"].(map[string]any); ok {
				for _, id := range slices.Sorted(maps.Keys(appsMap)) {
					appName := id
					if cfgMap, ok := appsMap[id].(map[string]any); ok {
						if explicit := strings.TrimSpace(strVal(cfgMap["app"])); explicit != "" {
							appName = explicit
						}
					}
					addApp(appName)
				}
			}
		}
	}
	sort.Strings(missingApps)

	if len(missingApps) > 0 {
		catalogs, err := loadConnectedCatalogs(homeDir, opts.Net)
		if err != nil {
			rollbackInstall()
			return InstallPresetResult{}, err
		}
		for _, nm := range missingApps {
			for _, cat := range catalogs {
				canon, im, found := lookupIndexApp(cat.idx, nm)
				if !found {
					continue
				}
				if compat, info := checkCatalogAppCompat(canon, cat.name, im, currentVer); !compat {
					res.SkippedIncompatible = append(res.SkippedIncompatible, info)
					break
				}
				srcOpt := ""
				if cat.name != "official" {
					srcOpt = cat.name
				}
				if _, iErr := InstallApp(homeDir, canon, InstallAppOptions{SourceName: srcOpt, Net: opts.Net}); iErr != nil {
					rollbackInstall()
					return InstallPresetResult{}, iErr
				}
				res.InstalledApps = append(res.InstalledApps, canon)
				break
			}
		}
	}
	sort.Slice(res.SkippedIncompatible, func(i, j int) bool {
		return res.SkippedIncompatible[i].Name < res.SkippedIncompatible[j].Name
	})
	return res, nil
}

// ListPresets returns all installed presets from apps.lock.json sorted by ref.
func ListPresets(homeDir string) ([]InstalledPresetInfo, error) {
	lock, err := ReadAppsLock(homeDir)
	if err != nil {
		return nil, mktFromTrust(err)
	}
	presets, _ := lock["presets"].(map[string]any)
	refs := slices.Sorted(maps.Keys(presets))
	out := make([]InstalledPresetInfo, 0, len(refs))
	for _, ref := range refs {
		m, _ := presets[ref].(map[string]any)
		relPath := strVal(m["path"])
		presetType := strVal(m["preset_type"])
		folder := strVal(m["folder"])
		if presetType == "" && relPath != "" {
			if b, rErr := os.ReadFile(filepath.Join(homeDir, filepath.FromSlash(relPath))); rErr == nil {
				var doc map[string]any
				if json.Unmarshal(b, &doc) == nil {
					presetType = strVal(doc["preset_type"])
					if folder == "" {
						folder = strVal(doc["folder"])
					}
				}
			}
		}
		out = append(out, InstalledPresetInfo{
			Ref: ref, Version: strVal(m["version"]), Source: strVal(m["source"]),
			Path: relPath, SHA256: strVal(m["sha256"]), InstalledAt: strVal(m["installed_at"]),
			PresetType: presetType, Folder: folder,
		})
	}
	return out, nil
}

func splitPresetRef(ref string) (string, string) {
	if strings.Contains(ref, "/") {
		parts := strings.SplitN(ref, "/", 2)
		return parts[0], parts[1]
	}
	return "local", ref
}

// ExportPreset verifies an installed preset and writes its contents to outputPath (file or directory).
func ExportPreset(homeDir, ref, outputPath string) (string, error) {
	prov, pn := splitPresetRef(strings.TrimSpace(ref))
	srcPath, err := VerifyInstalledPreset(homeDir, prov, pn, nil, nil)
	if err != nil {
		return "", mktFromTrust(err)
	}
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return "", err
	}
	if info, sErr := os.Stat(outputPath); sErr == nil && info.IsDir() {
		if err := os.WriteFile(filepath.Join(outputPath, "preset.json"), raw, 0o600); err != nil {
			return "", err
		}
		if agentsSrc := filepath.Join(filepath.Dir(srcPath), "AGENTS.md"); filepath.Base(srcPath) == "preset.json" && pathExists(agentsSrc) {
			aRaw, err := os.ReadFile(agentsSrc)
			if err != nil {
				return "", err
			}
			if err := os.WriteFile(filepath.Join(outputPath, "AGENTS.md"), aRaw, 0o600); err != nil {
				return "", err
			}
		}
		return outputPath, nil
	}
	if err := os.MkdirAll(filepath.Dir(outputPath), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(outputPath, raw, 0o600); err != nil {
		return "", err
	}
	return outputPath, nil
}

// RemovePreset deletes an installed preset (flat file or directory) and removes its entry from apps.lock.json.
func RemovePreset(homeDir, ref string) (string, error) {
	rawProv, rawPN := splitPresetRef(strings.TrimSpace(ref))
	key, p, err := ResolvePresetPath(homeDir, rawProv, rawPN, nil)
	if err != nil {
		return "", mktFromTrust(err)
	}
	isDir := filepath.Base(p) == "preset.json"
	target := p
	if isDir {
		target = filepath.Dir(p)
	}
	if err := removePresetTarget(target, isDir); err != nil {
		return "", err
	}
	if _, err := UpdateAppsLock(homeDir, func(d map[string]any) error {
		delete(d["presets"].(map[string]any), key)
		return nil
	}); err != nil {
		return "", mktFromTrust(err)
	}
	return key, nil
}
