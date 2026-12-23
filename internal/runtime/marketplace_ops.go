package runtime

import (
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
	lock, err := ReadAppsLock(homeDir)
	if err != nil {
		return nil, mktFromTrust(err)
	}
	if cur, ok := lock["apps"].(map[string]any)[cn].(map[string]any); ok && strVal(cur["source"]) != "local" && !opts.Force {
		return nil, mktErr("EXISTS", fmt.Sprintf("app '%s' already installed from '%s'; pass --force to replace", cn, strVal(cur["source"])), nil)
	}
	tmp, err := os.MkdirTemp("", "dg-reg-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = ClearReadonlyTree(tmp); _ = os.RemoveAll(tmp) }()
	stg := filepath.Join(tmp, "stg")
	if err := os.MkdirAll(stg, 0o700); err != nil {
		return nil, err
	}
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
	fmap, err := buildFileHashMap(stg)
	if err != nil {
		return nil, err
	}
	dstDir := filepath.Join(homeDir, "apps", cn)
	if core.IsPathLink(homeDir) || core.IsPathLink(filepath.Join(homeDir, "apps")) || core.IsPathLink(dstDir) {
		return nil, mktErr("TAMPER_DETECTED", "symlink:"+dstDir, nil)
	}
	if err := swapInstalledDir(stg, dstDir); err != nil {
		return nil, err
	}
	kind := "script"
	if isPureSkill {
		kind = "skill"
		ep = ""
	}
	le := map[string]any{
		"version": version, "api_version": 1, "source": "local", "source_url": "local",
		"kind": kind, "platform": CurrentPlatform("", ""), "entrypoint": ep,
		"files": fmap, "installed_at": time.Now().UTC().Format(time.RFC3339),
	}
	if _, err := UpdateAppsLock(homeDir, func(d map[string]any) error { d["apps"].(map[string]any)[cn] = le; return nil }); err != nil {
		return nil, mktFromTrust(err)
	}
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

// RemoveApp deletes an installed app directory and removes its entry from apps.lock.json.
func RemoveApp(homeDir, name string, confirmOwner bool) (string, error) {
	an, err := trustID(name, "app", "TRUST_ERROR")
	if err != nil {
		return "", mktFromTrust(err)
	}
	lock, err := ReadAppsLock(homeDir)
	if err != nil {
		return "", mktFromTrust(err)
	}
	if cur, ok := lock["apps"].(map[string]any)[an].(map[string]any); ok && strVal(cur["source"]) == "local" && !confirmOwner {
		return "", mktErr("NEEDS_OWNER", fmt.Sprintf("owner confirmation required to remove local app '%s'; pass --confirm-owner", an), nil)
	}
	ad := filepath.Join(homeDir, "apps", an)
	if core.IsPathLink(ad) {
		_ = os.Remove(ad)
	} else if pathExists(ad) {
		_ = ClearReadonlyTree(ad)
		if err := os.RemoveAll(ad); err != nil {
			return "", err
		}
	}
	if _, err := UpdateAppsLock(homeDir, func(d map[string]any) error {
		delete(d["apps"].(map[string]any), an)
		return nil
	}); err != nil {
		return "", mktFromTrust(err)
	}
	return an, nil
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
	idxCache := map[string]map[string]any{}
	for _, nm := range names {
		cur, hasCur := apps[nm].(map[string]any)
		srcKey := "official"
		if hasCur && strVal(cur["source"]) != "" {
			srcKey = strVal(cur["source"])
		}
		srcOpt := ""
		var so map[string]any
		if srcKey != "official" {
			srcOpt = srcKey
			so = srcByName[srcKey]
		}
		var idx map[string]any
		idxLoaded := false
		if srcKey == "official" || so != nil {
			var ok bool
			idx, ok = idxCache[srcKey]
			if !ok {
				if loaded, lerr := loadSourceIndex(so, opts.Net); lerr == nil {
					idx, idxCache[srcKey] = loaded, loaded
					ok = true
				}
			}
			idxLoaded = ok
		}
		if idxLoaded {
			if _, im, found := lookupIndexApp(idx, nm); found {
				if opts.CurrentVersion != "" {
					if compat, info := checkCatalogAppCompat(nm, srcKey, im, opts.CurrentVersion); !compat {
						res.SkippedIncompatible = append(res.SkippedIncompatible, info)
						continue
					}
				}
				if hasCur {
					catVer := strVal(im["version"])
					catSHA := strings.ToLower(strings.TrimSpace(strVal(im["manifest_sha256"])))
					curFiles, _ := cur["files"].(map[string]any)
					curSHA := strings.ToLower(strings.TrimSpace(strVal(curFiles["app.json"])))
					if catVer != "" && strVal(cur["version"]) == catVer && catSHA != "" && curSHA == catSHA {
						if _, verr := VerifyInstalledApp(homeDir, nm, lock); verr == nil {
							cleanupStaleInstalledBackups(filepath.Join(homeDir, "apps", nm))
							res.Unchanged = append(res.Unchanged, nm)
							continue
						}
					}
				}
			}
		}
		ent, err := InstallApp(homeDir, nm, InstallAppOptions{SourceName: srcOpt, Net: opts.Net})
		if err != nil {
			return res, err
		}
		res.Updated = append(res.Updated, ent)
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
