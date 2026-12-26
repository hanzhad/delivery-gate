package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

// RegisterLocalAppOptions configures RegisterLocalApp behavior.
type RegisterLocalAppOptions struct {
	Name                string
	ConfirmOwner, Force bool
}

// InstalledAppInfo summarizes an installed app entry from apps.lock.json.
type InstalledAppInfo struct {
	Name, Version, Source, SourceURL, Kind, Platform, Entrypoint, InstalledAt string
	Files                                                                     map[string]string
}

// UpdateAppsOptions configures UpdateApps behavior.
type UpdateAppsOptions struct {
	Name           string
	CurrentVersion string
	Net            MarketplaceNet
}

// UpdateAppsResult summarizes updated, unchanged, skipped local, and incompatible apps.
type UpdateAppsResult struct {
	Updated             []map[string]any
	Unchanged           []string
	SkippedLocal        []string
	SkippedIncompatible []IncompatibleApp
}

// RegisterLocalApp snapshots and locks a validated local app directory into homeDir.
func RegisterLocalApp(homeDir, srcPath string, opts RegisterLocalAppOptions) (map[string]any, error) {
	if !opts.ConfirmOwner {
		return nil, mktErr("NEEDS_OWNER", "owner confirmation required to register local app; pass --confirm-owner", nil)
	}
	if strings.TrimSpace(srcPath) == "" {
		return nil, mktErr("NOT_FOUND", "missing source directory", nil)
	}
	srcDir := expandHomePath(srcPath)
	if core.IsPathLink(srcDir) {
		return nil, mktErr("TAMPER_DETECTED", "symlink:"+srcDir, nil)
	}
	if st, err := os.Stat(srcDir); err != nil || !st.IsDir() {
		return nil, mktErr("NOT_FOUND", "missing source directory:"+srcDir, err)
	}
	hRes, sRes, sep := resolveAbs(homeDir), resolveAbs(srcDir), string(filepath.Separator)
	if sRes == hRes || strings.HasPrefix(sRes, hRes+sep) || strings.HasPrefix(hRes, sRes+sep) {
		return nil, mktErr("CONFIG_ERROR", "source path overlaps home_dir:"+srcDir, nil)
	}
	mp := filepath.Join(srcDir, "app.json")
	if core.IsPathLink(mp) {
		return nil, mktErr("TAMPER_DETECTED", "symlink:"+mp, nil)
	}
	if mst, err := os.Lstat(mp); err != nil || !mst.Mode().IsRegular() {
		return nil, mktErr("CONFIG_ERROR", "missing app.json:"+srcDir, err)
	}
	mb, err := os.ReadFile(mp)
	if err != nil {
		return nil, mktErr("CONFIG_ERROR", fmt.Sprintf("bad app.json:%v", err), err)
	}
	mf, err := parseJSONObject(mb, "app.json", "CONFIG_ERROR")
	if err != nil {
		return nil, err
	}
	sc, okSc := asIntStrict(mf["schema"])
	av, okAv := asIntStrict(mf["api_version"])
	if !okSc || sc != 1 || !okAv || av != 1 {
		return nil, mktErr("CONFIG_ERROR", "bad app.json: schema and api_version must be 1", nil)
	}
	var reqName, mfName string
	if opts.Name != "" {
		if reqName, err = trustID(opts.Name, "app", "CONFIG_ERROR"); err != nil {
			return nil, mktFromTrust(err)
		}
	}
	if v, has := mf["name"]; has && v != nil {
		if mfName, err = trustID(v, "app", "CONFIG_ERROR"); err != nil {
			return nil, mktFromTrust(err)
		}
	}
	if reqName != "" && mfName != "" && reqName != mfName {
		return nil, mktErr("CONFIG_ERROR", fmt.Sprintf("app name mismatch:%s != %s", reqName, mfName), nil)
	}
	cn := firstNonEmptyRT(reqName, mfName)
	if cn == "" {
		return nil, mktErr("CONFIG_ERROR", "bad app.json: missing name", nil)
	}
	if _, err := ValidateAppManifest(mf, cn); err != nil {
		return nil, mktFromTrust(err)
	}
	version := firstNonEmptyRT(strings.TrimSpace(strVal(mf["version"])), "local")
	isPureSkill := isPureSkillManifest(mf)
	isDeclGuard := isDeclarativeOnlyGuard(mf)
	ep, hasTarget := "", false
	if isPureSkill {
		if err := ValidateSkillTree(srcDir); err != nil {
			return nil, mktFromTrust(err)
		}
		hasTarget = true
	}
	if cmdRaw, has := mf["command"]; has && cmdRaw != nil {
		cmd, ok := cmdRaw.([]any)
		if !ok || len(cmd) == 0 {
			return nil, mktErr("CONFIG_ERROR", "bad app.json:"+cn+": invalid command", nil)
		}
		for _, item := range cmd {
			if s, ok := item.(string); !ok || strings.TrimSpace(s) == "" || strings.ContainsRune(s, 0) || strings.Contains(s, "..") {
				return nil, mktErr("CONFIG_ERROR", "bad app.json:"+cn+": invalid command", nil)
			}
		}
		hasTarget = true
	}
	if epRaw, has := mf["entrypoint"]; has && epRaw != nil && strVal(epRaw) != "" {
		if ep, err = trustRel(epRaw, cn); err != nil {
			return nil, mktFromTrust(err)
		}
		epPath := filepath.Join(srcDir, filepath.FromSlash(ep))
		if core.IsPathLink(epPath) {
			return nil, mktErr("TAMPER_DETECTED", "symlink:"+epPath, nil)
		}
		if est, err := os.Lstat(epPath); err != nil || !est.Mode().IsRegular() {
			return nil, mktErr("CONFIG_ERROR", "bad app.json:"+cn+": missing entrypoint "+ep, err)
		}
		hasTarget = true
	}
	if !hasTarget && !isDeclGuard {
		return nil, mktErr("CONFIG_ERROR", "bad app.json:"+cn+": missing entrypoint or command", nil)
	}
	if sfiles, ok := mf["files"].(map[string]any); ok {
		for rp, exp := range sfiles {
			rel, err := trustRel(rp, cn)
			if err != nil {
				return nil, mktFromTrust(err)
			}
			got, err := SHA256File(filepath.Join(srcDir, filepath.FromSlash(rel)))
			if err != nil {
				return nil, mktFromTrust(err)
			}
			if got != strings.ToLower(strVal(exp)) {
				return nil, mktErr("TAMPER_DETECTED", "sha256 mismatch:"+cn+"/"+rel, nil)
			}
		}
	}
	snap, err := ReadAppsLockSnapshot(homeDir)
	if err != nil {
		return nil, mktFromTrust(err)
	}
	if cur, ok := snap.AppEntry(cn); ok && strVal(cur["source"]) != "local" && !opts.Force {
		return nil, mktErr("EXISTS", fmt.Sprintf("app '%s' already installed from '%s'; pass --force to replace", cn, strVal(cur["source"])), nil)
	}
	stg, err := NewAppStageDir(homeDir, cn)
	if err != nil {
		return nil, mktFromTrust(err)
	}
	stagedHanded := false
	defer func() {
		if !stagedHanded {
			_ = ClearReadonlyTree(stg)
			_ = os.RemoveAll(stg)
		}
	}()
	if err := snapshotLocalAppTree(srcDir, stg); err != nil {
		return nil, err
	}
	if mf["name"] == nil {
		norm := maps.Clone(mf)
		norm["name"] = cn
		rawNorm, _ := json.MarshalIndent(norm, "", "  ")
		if err := os.WriteFile(filepath.Join(stg, "app.json"), append(rawNorm, '\n'), 0o600); err != nil {
			return nil, err
		}
	}
	staged, err := StageAppRevision(homeDir, cn, stg)
	stagedHanded = true
	if err != nil {
		return nil, mktFromTrust(err)
	}
	kind := "script"
	if isPureSkill {
		kind = "skill"
		ep = ""
	}
	le := map[string]any{
		"version": version, "api_version": 1, "source": "local", "source_url": "local",
		"kind": kind, "platform": CurrentPlatform("", ""), "entrypoint": ep,
		"revision": staged.Revision, "dir": staged.RelDir,
		"files": staged.Files, "installed_at": time.Now().UTC().Format(time.RFC3339),
	}
	if _, err := UpdateAppsLock(homeDir, func(d map[string]any) error {
		if cur, ok := d["apps"].(map[string]any)[cn].(map[string]any); ok && strVal(cur["source"]) != "local" && !opts.Force {
			return mktErr("EXISTS", fmt.Sprintf("app '%s' already installed from '%s'; pass --force to replace", cn, strVal(cur["source"])), nil)
		}
		d["apps"].(map[string]any)[cn] = le
		return nil
	}); err != nil {
		return nil, mktFromTrust(err)
	}
	_ = GCRevisions(homeDir, GCOptions{})
	out := maps.Clone(le)
	out["name"] = cn
	return out, nil
}

func snapshotLocalAppTree(srcDir, stg string) error {
	return filepath.WalkDir(srcDir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || p == srcDir {
			return werr
		}
		if core.IsPathLink(p) {
			return mktErr("TAMPER_DETECTED", "symlink:"+p, nil)
		}
		if d.Name() == ".delivery-gate" {
			return mktErr("TAMPER_DETECTED", "forbidden path:"+p, nil)
		}
		if d.Name() == ".git" || d.Name() == "__pycache__" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		fst, err := os.Lstat(p)
		if err != nil || !fst.Mode().IsRegular() {
			return mktErr("TAMPER_DETECTED", "non-regular file:"+p, err)
		}
		rel, err := filepath.Rel(srcDir, p)
		if err != nil {
			return err
		}
		dstP := filepath.Join(stg, rel)
		if err := os.MkdirAll(filepath.Dir(dstP), 0o700); err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(dstP, b, fst.Mode().Perm()|0o600)
	})
}

// PrecheckRemoveApp validates app name and local owner confirmation against a read-only snapshot.
func PrecheckRemoveApp(homeDir, name string, confirmOwner bool) (string, error) {
	an, err := trustID(name, "app", "TRUST_ERROR")
	if err != nil {
		return "", mktFromTrust(err)
	}
	snap, err := ReadAppsLockSnapshot(homeDir)
	if err != nil {
		return "", mktFromTrust(err)
	}
	if cur, ok := snap.AppEntry(an); ok && strVal(cur["source"]) == "local" && !confirmOwner {
		return "", mktErr("NEEDS_OWNER", fmt.Sprintf("owner confirmation required to remove local app '%s'; pass --confirm-owner", an), nil)
	}
	return an, nil
}

// RemoveApp removes an app entry from apps.lock.json and retires its revision via two-phase GC.
func RemoveApp(homeDir, name string, confirmOwner bool) (string, error) {
	an, err := trustID(name, "app", "TRUST_ERROR")
	if err != nil {
		return "", mktFromTrust(err)
	}
	if _, err := UpdateAppsLock(homeDir, func(d map[string]any) error {
		if cur, ok := d["apps"].(map[string]any)[an].(map[string]any); ok && strVal(cur["source"]) == "local" && !confirmOwner {
			return mktErr("NEEDS_OWNER", fmt.Sprintf("owner confirmation required to remove local app '%s'; pass --confirm-owner", an), nil)
		}
		delete(d["apps"].(map[string]any), an)
		return nil
	}); err != nil {
		return "", mktFromTrust(err)
	}
	_ = GCRevisions(homeDir, GCOptions{})
	return an, nil
}

// RemoveAppCleanupResult summarizes config cleanup performed after removing an app.
type RemoveAppCleanupResult struct {
	CleanedGlobal   bool
	CleanedProjects []string
	Warnings        []string
}

func pruneAppsMap(m map[string]any, appName string) bool {
	if m == nil {
		return false
	}
	changed := false
	for id, v := range m {
		vm, _ := v.(map[string]any)
		if id == appName || strVal(vm["app"]) == appName {
			delete(m, id)
			changed = true
		}
	}
	return changed
}

func pruneAppFromRawConfig(raw map[string]any, appName string) bool {
	if raw == nil || appName == "" {
		return false
	}
	changed := false
	if apps, ok := raw["apps"].(map[string]any); ok {
		if pruneAppsMap(apps, appName) {
			changed = true
		}
	}
	if repos, ok := raw["repos"].(map[string]any); ok {
		for _, rv := range repos {
			rm, ok := rv.(map[string]any)
			if !ok {
				continue
			}
			if rApps, ok := rm["apps"].(map[string]any); ok {
				if pruneAppsMap(rApps, appName) {
					changed = true
				}
			}
		}
	}
	return changed
}

func pruneHarnessFromRawConfig(raw map[string]any, appName string) bool {
	if raw == nil || appName == "" {
		return false
	}
	switch h := raw["harnesses"].(type) {
	case []any:
		out := make([]any, 0, len(h))
		changed := false
		for _, item := range h {
			if strVal(item) == appName {
				changed = true
				continue
			}
			out = append(out, item)
		}
		if changed {
			raw["harnesses"] = out
		}
		return changed
	case []string:
		out := make([]string, 0, len(h))
		changed := false
		for _, item := range h {
			if item == appName {
				changed = true
				continue
			}
			out = append(out, item)
		}
		if changed {
			raw["harnesses"] = out
		}
		return changed
	case map[string]any:
		if _, ok := h[appName]; ok {
			delete(h, appName)
			return true
		}
	}
	return false
}

// CleanupRemovedAppFromConfigs prunes direct and aliased references to appName
// from the global config and all known project configs (including v4 workspace repos).
func CleanupRemovedAppFromConfigs(ctx context.Context, env RuntimeEnv, appName string, harnessSync HarnessSyncFunc) RemoveAppCleanupResult {
	res := RemoveAppCleanupResult{
		CleanedProjects: []string{},
		Warnings:        []string{},
	}
	if strings.TrimSpace(appName) == "" {
		return res
	}
	if lockErr := withHomeConfigLock(ctx, env.HomeDir, func() error {
		rawHC, rErr := loadHomeConfigRaw(env.HomeDir)
		if rErr != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("global config read warning while removing %s: %v", appName, rErr))
			return nil
		}
		changed := pruneAppFromRawConfig(rawHC, appName)
		if pruneHarnessFromRawConfig(rawHC, appName) {
			changed = true
		}
		if !changed {
			return nil
		}
		if _, _, sErr := SaveHomeConfig(env.HomeDir, rawHC); sErr != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("global config validation warning after removing %s: %v", appName, sErr))
			if _, wErr := atomicWriteJSON(filepath.Join(env.HomeDir, "config.json"), rawHC, 0o600); wErr != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("global config fallback write failed while removing %s: %v", appName, wErr))
				return nil
			}
		}
		res.CleanedGlobal = true
		return nil
	}); lockErr != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("global config lock warning while removing %s: %v", appName, lockErr))
	}
	if res.CleanedGlobal {
		_, _ = SyncGlobalRules(ctx, SyncRulesOptions{Env: &env, HarnessSync: harnessSync})
	}
	known, kErr := LoadKnownProjects(env.StateDir)
	if kErr != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("known projects read warning while removing %s: %v", appName, kErr))
		return res
	}
	for _, kp := range known {
		cfgPath := filepath.Join(kp.ProjectRoot, ".delivery-gate", "config.json")
		if core.IsPathLink(cfgPath) {
			continue
		}
		if _, stErr := os.Stat(cfgPath); stErr != nil {
			continue
		}
		rawCfg, rErr := core.ReadConfigJSON(cfgPath, "CONFIG_ERROR")
		if rErr != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("project %s config read warning while removing %s: %v", kp.ProjectSlug, appName, rErr))
			continue
		}
		if !pruneAppFromRawConfig(rawCfg, appName) {
			continue
		}
		if _, wErr := atomicWriteJSON(cfgPath, rawCfg, 0o600); wErr != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("project %s config write warning while removing %s: %v", kp.ProjectSlug, appName, wErr))
			continue
		}
		res.CleanedProjects = append(res.CleanedProjects, kp.ProjectSlug)
	}
	return res
}

// ListApps returns all installed apps from apps.lock.json sorted by name.
func ListApps(homeDir string) ([]InstalledAppInfo, error) {
	lock, err := ReadAppsLock(homeDir)
	if err != nil {
		return nil, mktFromTrust(err)
	}
	apps, _ := lock["apps"].(map[string]any)
	names := slices.Sorted(maps.Keys(apps))
	out := make([]InstalledAppInfo, 0, len(names))
	for _, nm := range names {
		m, _ := apps[nm].(map[string]any)
		files := map[string]string{}
		if fm, ok := m["files"].(map[string]any); ok {
			for fk, fv := range fm {
				files[fk] = strVal(fv)
			}
		}
		out = append(out, InstalledAppInfo{
			Name: nm, Version: strVal(m["version"]), Source: strVal(m["source"]),
			SourceURL: strVal(m["source_url"]), Kind: strVal(m["kind"]),
			Platform: strVal(m["platform"]), Entrypoint: strVal(m["entrypoint"]),
			InstalledAt: strVal(m["installed_at"]), Files: files,
		})
	}
	return out, nil
}

func applyStagedApps(homeDir string, am map[string]any, staged []*stagedAppPlan, isMissing []bool, force bool) error {
	for i, sp := range staged {
		cur, exists := am[sp.name].(map[string]any)
		miss := isMissing != nil && isMissing[i]
		if !force && ((miss && exists) || (!miss && (!exists || strVal(cur["source"]) == "local"))) {
			sp.cleanupStage()
			continue
		}
		if sp.kind == "presets" {
			defer sp.cleanupStage()
			if err := swapInstalledDir(sp.stageDir, filepath.Join(homeDir, "apps", sp.name)); err != nil {
				return err
			}
		}
		am[sp.name] = sp.entry
	}
	return nil
}

func appResultMap(sp *stagedAppPlan) map[string]any {
	out := maps.Clone(sp.entry)
	out["name"] = sp.name
	return out
}

func stageInstalledAppUpdates(homeDir string, names []string, apps, lock map[string]any, srcByName map[string]map[string]any, idxCache map[string]map[string]any, currentVer string, netCfg MarketplaceNet, strictIdx bool) (staged []*stagedAppPlan, uncommit, unchanged []string, incompat []IncompatibleApp, err error) {
	for _, nm := range names {
		cur, hasCur := apps[nm].(map[string]any)
		srcKey := firstNonEmptyRT(strVal(cur["source"]), "official")
		var so map[string]any
		if srcKey != "official" {
			so = srcByName[srcKey]
		}
		idx, ok := idxCache[srcKey]
		if !ok {
			loaded, lerr := loadSourceIndex(so, netCfg)
			if lerr != nil {
				if strictIdx {
					return staged, uncommit, unchanged, incompat, lerr
				}
				continue
			}
			idx, idxCache[srcKey] = loaded, loaded
		}
		cn, im, found := lookupIndexApp(idx, nm)
		if !found {
			return staged, uncommit, unchanged, incompat, mktErr("UNTRUSTED_APP", "untrusted app:"+nm, nil)
		}
		if currentVer != "" {
			if compat, info := checkCatalogAppCompat(nm, srcKey, im, currentVer); !compat {
				incompat = append(incompat, info)
				continue
			}
		}
		catVer, catSHA := strVal(im["version"]), strings.ToLower(strings.TrimSpace(strVal(im["manifest_sha256"])))
		curFiles, _ := cur["files"].(map[string]any)
		if hasCur && catVer != "" && strVal(cur["version"]) == catVer && catSHA != "" && strings.ToLower(strings.TrimSpace(strVal(curFiles["app.json"]))) == catSHA {
			if _, verr := VerifyInstalledApp(homeDir, nm, lock); verr == nil {
				cleanupStaleInstalledBackups(filepath.Join(homeDir, "apps", nm))
				unchanged = append(unchanged, nm)
				continue
			}
		}
		sp, sErr := stageAppFromIndex(homeDir, cn, im, so, InstallAppOptions{SourceName: srcKey, Net: netCfg})
		if sErr != nil {
			return staged, uncommit, unchanged, incompat, sErr
		}
		if sp.uncommit != "" {
			uncommit = append(uncommit, sp.uncommit)
		}
		staged = append(staged, sp)
	}
	return staged, uncommit, unchanged, incompat, nil
}

// UpdateApps updates installed non-local apps, skipping apps whose locked version and digest already match the catalog.
func UpdateApps(homeDir string, opts UpdateAppsOptions) (UpdateAppsResult, error) {
	lock, err := ReadAppsLock(homeDir)
	if err != nil {
		return UpdateAppsResult{}, mktFromTrust(err)
	}
	apps, _ := lock["apps"].(map[string]any)
	var names []string
	var res UpdateAppsResult
	if tgt := strings.TrimSpace(opts.Name); tgt != "" {
		cur, ok := apps[tgt].(map[string]any)
		if !ok {
			return res, mktErr("NOT_FOUND", fmt.Sprintf("app '%s' is not installed", tgt), nil)
		}
		if strVal(cur["source"]) == "local" {
			return res, mktErr("CONFIG_ERROR", fmt.Sprintf("local app '%s' must be updated via 'delivery-gate app register <path> --confirm-owner'", tgt), nil)
		}
		names = []string{tgt}
	} else {
		allNames := slices.Sorted(maps.Keys(apps))
		for _, nm := range allNames {
			if cur, ok := apps[nm].(map[string]any); ok && strVal(cur["source"]) == "local" {
				res.SkippedLocal = append(res.SkippedLocal, nm)
			} else {
				names = append(names, nm)
			}
		}
	}
	sources, err := LoadSources(homeDir)
	if err != nil {
		return res, mktFromTrust(err)
	}
	srcByName := map[string]map[string]any{}
	for _, s := range sources {
		if nm := strVal(s["name"]); nm != "" {
			srcByName[nm] = s
		}
	}
	staged, uncommit, unchanged, incompat, err := stageInstalledAppUpdates(homeDir, names, apps, lock, srcByName, map[string]map[string]any{}, opts.CurrentVersion, opts.Net, true)
	res.Unchanged, res.SkippedIncompatible = unchanged, incompat
	abort := func() {
		for _, sp := range staged {
			sp.cleanupStage()
		}
		_ = GCRevisions(homeDir, GCOptions{UncommittedPaths: uncommit})
	}
	if err != nil {
		abort()
		return res, err
	}
	if len(staged) > 0 {
		if _, err := UpdateAppsLock(homeDir, func(d map[string]any) error {
			return applyStagedApps(homeDir, d["apps"].(map[string]any), staged, nil, false)
		}); err != nil {
			abort()
			return res, mktFromTrust(err)
		}
		_ = GCRevisions(homeDir, GCOptions{})
		for _, sp := range staged {
			res.Updated = append(res.Updated, appResultMap(sp))
		}
	}
	sort.Strings(res.Unchanged)
	sort.Strings(res.SkippedLocal)
	return res, nil
}

// AddSource validates and saves a custom app/preset source repository in sources.json.
func AddSource(homeDir, rawURL, name, ref string) (SourceSpec, error) {
	spec, err := NormalizeSourceURL(rawURL, NormalizeSourceOptions{Name: name, Ref: ref})
	if err != nil {
		return SourceSpec{}, mktFromTrust(err)
	}
	cur, err := LoadSources(homeDir)
	if err != nil {
		return SourceSpec{}, mktFromTrust(err)
	}
	var kept []map[string]any
	for _, s := range cur {
		if strVal(s["name"]) != spec.Name {
			kept = append(kept, s)
		}
	}
	var repoVal any
	if spec.Repo != nil {
		repoVal = *spec.Repo
	}
	kept = append(kept, map[string]any{
		"name": spec.Name, "url": spec.URL, "repo": repoVal,
		"ref": spec.Ref, "auth": spec.Auth, "added_at": spec.AddedAt,
	})
	if _, err := SaveSources(homeDir, kept); err != nil {
		return SourceSpec{}, mktFromTrust(err)
	}
	return spec, nil
}

// ListSources returns all configured custom sources from sources.json.
func ListSources(homeDir string) ([]map[string]any, error) {
	srcs, err := LoadSources(homeDir)
	if err != nil {
		return nil, mktFromTrust(err)
	}
	return srcs, nil
}

// RemoveSource removes a named source from sources.json.
func RemoveSource(homeDir, name string) (string, error) {
	cur, err := LoadSources(homeDir)
	if err != nil {
		return "", mktFromTrust(err)
	}
	var kept []map[string]any
	for _, s := range cur {
		if strVal(s["name"]) != name {
			kept = append(kept, s)
		}
	}
	if len(kept) == len(cur) {
		return "", mktErr("NOT_FOUND", "unknown source:"+name, nil)
	}
	if _, err := SaveSources(homeDir, kept); err != nil {
		return "", mktFromTrust(err)
	}
	return name, nil
}
