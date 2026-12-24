package runtime

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/hanzhad/delivery-gate/internal/core"
)

const upgradeAdviceMsg = "Run 'delivery-gate upgrade' to upgrade the core engine before updating incompatible apps."

// IncompatibleApp describes an app skipped because the current core cannot run it.
type IncompatibleApp struct {
	Name             string `json:"name"`
	Source           string `json:"source"`
	Reason           string `json:"reason"`
	MinEngineVersion string `json:"min_engine_version,omitempty"`
	APIVersion       int    `json:"api_version,omitempty"`
}

// UpdateOptions configures the unified Update workflow.
type UpdateOptions struct {
	CurrentVersion string
	StateDir       string
	Net            MarketplaceNet
}

// UpdateResult summarizes preset updates, preset app installs, app updates, skips, and rule syncs.
type UpdateResult struct {
	OK                     bool                  `json:"ok"`
	UpdatedPresets         []InstalledPresetInfo `json:"updated_presets"`
	ActivatedGlobalPresets []string              `json:"activated_global_presets,omitempty"`
	InstalledApps          []string              `json:"installed_apps"`
	UpdatedApps            []map[string]any      `json:"updated_apps"`
	UnchangedApps          []string              `json:"unchanged_apps"`
	SkippedLocal           []string              `json:"skipped_local"`
	SkippedIncompatible    []IncompatibleApp     `json:"skipped_incompatible"`
	SyncedGlobal           bool                  `json:"synced_global"`
	SyncedProjects         int                   `json:"synced_projects"`
	Warnings               []string              `json:"warnings,omitempty"`
	Advice                 string                `json:"advice,omitempty"`
}

type parsedSemver struct {
	major, minor, patch int
	pre                 string
}

func parseSimpleSemver(raw string) (parsedSemver, bool) {
	s := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	pre := ""
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre, s = s[idx+1:], s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return parsedSemver{}, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	minV, err2 := strconv.Atoi(parts[1])
	pat, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || maj < 0 || minV < 0 || pat < 0 {
		return parsedSemver{}, false
	}
	return parsedSemver{major: maj, minor: minV, patch: pat, pre: pre}, true
}

func isCoreVersionCompatible(minEngineVer, currentVer string) (bool, string) {
	minTrim := strings.TrimSpace(minEngineVer)
	if minTrim == "" {
		return true, ""
	}
	req, okReq := parseSimpleSemver(minTrim)
	cur, okCur := parseSimpleSemver(currentVer)
	if !okReq || !okCur {
		return true, ""
	}
	switch {
	case cur.major != req.major:
		if cur.major < req.major {
			return false, fmt.Sprintf("requires core >= %s (current %s)", minTrim, currentVer)
		}
	case cur.minor != req.minor:
		if cur.minor < req.minor {
			return false, fmt.Sprintf("requires core >= %s (current %s)", minTrim, currentVer)
		}
	case cur.patch != req.patch:
		if cur.patch < req.patch {
			return false, fmt.Sprintf("requires core >= %s (current %s)", minTrim, currentVer)
		}
	case cur.pre != "" && req.pre == "":
		return false, fmt.Sprintf("requires core >= %s (current %s)", minTrim, currentVer)
	}
	return true, ""
}

func checkCatalogAppCompat(name, source string, meta map[string]any, currentVer string) (bool, IncompatibleApp) {
	if rawAPI, has := meta["api_version"]; has && rawAPI != nil {
		if av, ok := asIntStrict(rawAPI); ok && av != 1 {
			return false, IncompatibleApp{
				Name:       name,
				Source:     source,
				APIVersion: av,
				Reason:     fmt.Sprintf("requires api_version %d (supported: 1)", av),
			}
		}
	}
	if minVer := strings.TrimSpace(strVal(meta["min_engine_version"])); minVer != "" {
		if ok, reason := isCoreVersionCompatible(minVer, currentVer); !ok {
			return false, IncompatibleApp{
				Name:             name,
				Source:           source,
				MinEngineVersion: minVer,
				Reason:           reason,
			}
		}
	}
	return true, IncompatibleApp{}
}

func collectActivePresetRefs(homeDir, stateDir string) []core.PresetRef {
	seen := map[string]bool{}
	var out []core.PresetRef
	addList := func(raw any) {
		items, ok := raw.([]any)
		if !ok {
			return
		}
		for _, item := range items {
			pm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			pn := strings.TrimSpace(strVal(pm["name"]))
			if pn == "" {
				continue
			}
			ap := strings.TrimSpace(strVal(pm["app"]))
			if ap == "" {
				ap = "local"
			}
			ref := core.PresetRef{App: ap, Name: pn}
			if !seen[ref.Key()] {
				seen[ref.Key()] = true
				out = append(out, ref)
			}
		}
	}
	if rawHC, err := loadHomeConfigRaw(homeDir); err == nil {
		addList(rawHC["presets"])
	}
	if strings.TrimSpace(stateDir) != "" {
		if projects, err := readKnownProjectsMap(stateDir); err == nil {
			keys := slices.Sorted(maps.Keys(projects))
			for _, k := range keys {
				projPath := firstNonEmptyRT(projects[k].ProjectRoot, k)
				cfgPath := filepath.Join(projPath, ".delivery-gate", "config.json")
				if st, err := os.Stat(cfgPath); err != nil || st.IsDir() {
					continue
				}
				if rawPC, err := core.ReadConfigJSON(cfgPath, "CONFIG_ERROR"); err == nil {
					addList(rawPC["presets"])
				}
			}
		}
	}
	return out
}

type connectedCatalog struct {
	name string
	obj  map[string]any
	idx  map[string]any
}

func loadConnectedCatalogs(homeDir string, netCfg MarketplaceNet) ([]connectedCatalog, error) {
	sources, err := LoadSources(homeDir)
	if err != nil {
		return nil, mktFromTrust(err)
	}
	var catalogs []connectedCatalog
	if offIdx, lerr := loadSourceIndex(nil, netCfg); lerr == nil {
		catalogs = append(catalogs, connectedCatalog{name: "official", obj: nil, idx: offIdx})
	}
	sortedSrcs := slices.Clone(sources)
	sort.Slice(sortedSrcs, func(i, j int) bool {
		return strVal(sortedSrcs[i]["name"]) < strVal(sortedSrcs[j]["name"])
	})
	for _, s := range sortedSrcs {
		sn := strVal(s["name"])
		if sn == "" {
			continue
		}
		if sIdx, lerr := loadSourceIndex(s, netCfg); lerr == nil {
			catalogs = append(catalogs, connectedCatalog{name: sn, obj: s, idx: sIdx})
		}
	}
	return catalogs, nil
}

// Update updates installed presets, installs missing apps required by active presets,
// updates compatible non-local apps, and records skipped local and incompatible apps.
func Update(homeDir string, opts UpdateOptions) (UpdateResult, error) {
	currentVer := firstNonEmptyRT(strings.TrimSpace(opts.CurrentVersion), Version)
	res := UpdateResult{
		OK:                  true,
		UpdatedPresets:      []InstalledPresetInfo{},
		InstalledApps:       []string{},
		UpdatedApps:         []map[string]any{},
		UnchangedApps:       []string{},
		SkippedLocal:        []string{},
		SkippedIncompatible: []IncompatibleApp{},
	}

	preLock, err := ReadAppsLock(homeDir)
	if err != nil {
		return UpdateResult{}, mktFromTrust(err)
	}
	preInstalledPresets := map[string]bool{}
	if pMap, ok := preLock["presets"].(map[string]any); ok {
		for k := range pMap {
			preInstalledPresets[k] = true
		}
	}

	presetsDir := filepath.Join(homeDir, "presets")
	backupDir, err := os.MkdirTemp("", "dg-update-backup-*")
	if err != nil {
		return UpdateResult{}, err
	}
	defer func() { _ = os.RemoveAll(backupDir) }()
	presetsBackupDir := filepath.Join(backupDir, "presets")
	presetsExisted, err := backupDirContents(presetsDir, presetsBackupDir)
	if err != nil {
		return UpdateResult{}, err
	}
	lockPath := filepath.Join(homeDir, "apps.lock.json")
	lockBytes, lockReadErr := os.ReadFile(lockPath)
	lockExisted := lockReadErr == nil
	if lockReadErr != nil && !os.IsNotExist(lockReadErr) {
		return UpdateResult{}, lockReadErr
	}
	cfgPath := filepath.Join(homeDir, "config.json")
	cfgBytes, cfgReadErr := os.ReadFile(cfgPath)
	cfgExisted := cfgReadErr == nil
	if cfgReadErr != nil && !os.IsNotExist(cfgReadErr) {
		return UpdateResult{}, cfgReadErr
	}

	rollbackUpdate := func() {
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
		if cfgExisted {
			_ = atomicWriteFile(cfgPath, cfgBytes, 0o600)
		} else {
			_ = os.Remove(cfgPath)
		}
	}

	updatedPresets, err := UpdatePresets(homeDir, UpdatePresetsOptions{Net: opts.Net})
	if err != nil {
		return UpdateResult{}, err
	}
	res.UpdatedPresets = updatedPresets

	catalogs, err := loadConnectedCatalogs(homeDir, opts.Net)
	if err != nil {
		rollbackUpdate()
		return UpdateResult{}, err
	}

	var newDefaultGlobalRefs []core.PresetRef
	for _, cat := range catalogs {
		pMap, _ := cat.idx["presets"].(map[string]any)
		for _, pn := range defaultGlobalPresetsFromIndex(cat.idx) {
			refKey := cat.name + "/" + pn
			if preInstalledPresets[refKey] {
				continue
			}
			pm, ok := pMap[pn].(map[string]any)
			if !ok {
				continue
			}
			info, iErr := installPresetFromMeta(homeDir, cat.name, pn, pm, cat.obj, opts.Net)
			if iErr != nil {
				rollbackUpdate()
				return UpdateResult{}, iErr
			}
			res.UpdatedPresets = append(res.UpdatedPresets, info)
			newDefaultGlobalRefs = append(newDefaultGlobalRefs, core.PresetRef{App: cat.name, Name: pn})
		}
		falseVal := false
		for _, pn := range defaultGlobalDisabledPresetsFromIndex(cat.idx) {
			refKey := cat.name + "/" + pn
			if preInstalledPresets[refKey] {
				continue
			}
			pm, ok := pMap[pn].(map[string]any)
			if !ok {
				continue
			}
			info, iErr := installPresetFromMeta(homeDir, cat.name, pn, pm, cat.obj, opts.Net)
			if iErr != nil {
				rollbackUpdate()
				return UpdateResult{}, iErr
			}
			res.UpdatedPresets = append(res.UpdatedPresets, info)
			newDefaultGlobalRefs = append(newDefaultGlobalRefs, core.PresetRef{App: cat.name, Name: pn, Enabled: &falseVal})
		}
	}

	lock, err := ReadAppsLock(homeDir)
	if err != nil {
		rollbackUpdate()
		return UpdateResult{}, mktFromTrust(err)
	}
	installedAppsMap, _ := lock["apps"].(map[string]any)

	activeRefs := append(collectActivePresetRefs(homeDir, opts.StateDir), newDefaultGlobalRefs...)
	var missingApps []string
	seenMissing := map[string]bool{}
	for _, ref := range activeRefs {
		refs, rErr := collectPresetAppRefs(homeDir, ref.App, ref.Name, lock)
		if rErr != nil {
			continue
		}
		for _, nm := range refs {
			if _, exists := installedAppsMap[nm]; exists || seenMissing[nm] {
				continue
			}
			seenMissing[nm] = true
			missingApps = append(missingApps, nm)
		}
	}
	sort.Strings(missingApps)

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
				rollbackUpdate()
				return UpdateResult{}, iErr
			}
			res.InstalledApps = append(res.InstalledApps, canon)
			break
		}
	}

	if len(newDefaultGlobalRefs) > 0 {
		postLock, err := ReadAppsLock(homeDir)
		if err != nil {
			rollbackUpdate()
			return UpdateResult{}, mktFromTrust(err)
		}
		postAppsMap, _ := postLock["apps"].(map[string]any)
		var activatableRefs []core.PresetRef
		for _, ref := range newDefaultGlobalRefs {
			reqApps, rErr := collectPresetAppRefs(homeDir, ref.App, ref.Name, postLock)
			if rErr != nil {
				continue
			}
			allPresent := true
			for _, nm := range reqApps {
				if _, exists := postAppsMap[nm]; !exists {
					allPresent = false
					break
				}
			}
			if allPresent {
				activatableRefs = append(activatableRefs, ref)
			}
		}
		activated, aErr := autoActivateDefaultGlobalPresets(homeDir, activatableRefs)
		if aErr != nil {
			rollbackUpdate()
			return UpdateResult{}, aErr
		}
		res.ActivatedGlobalPresets = activated
	}

	upRes, err := UpdateApps(homeDir, UpdateAppsOptions{CurrentVersion: currentVer, Net: opts.Net})
	if err != nil {
		return UpdateResult{}, err
	}
	for _, u := range upRes.Updated {
		if slices.Contains(res.InstalledApps, strVal(u["name"])) {
			continue
		}
		res.UpdatedApps = append(res.UpdatedApps, u)
	}
	for _, nm := range upRes.Unchanged {
		if slices.Contains(res.InstalledApps, nm) {
			continue
		}
		res.UnchangedApps = append(res.UnchangedApps, nm)
	}
	res.SkippedLocal = append(res.SkippedLocal, upRes.SkippedLocal...)
	res.SkippedIncompatible = append(res.SkippedIncompatible, upRes.SkippedIncompatible...)
	sort.Slice(res.SkippedIncompatible, func(i, j int) bool {
		return res.SkippedIncompatible[i].Name < res.SkippedIncompatible[j].Name
	})
	if len(res.SkippedIncompatible) > 0 {
		res.Advice = upgradeAdviceMsg
	}
	return res, nil
}
