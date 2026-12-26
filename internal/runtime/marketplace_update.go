package runtime

import (
	"context"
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
	preDefaultGlobal := map[string]bool{}
	if pMap, ok := preLock["presets"].(map[string]any); ok {
		for k, raw := range pMap {
			preInstalledPresets[k] = true
			if ent, ok := raw.(map[string]any); ok {
				if dg, ok := ent["default_global"].(bool); ok && dg {
					preDefaultGlobal[k] = true
				}
			}
		}
	}
	var prevApps []core.AppBinding
	if _, prevResolved, prevErr := ResolveGlobalConfig(homeDir, preLock); prevErr == nil {
		prevApps = prevResolved.Apps
	}

	cfgPath := filepath.Join(homeDir, "config.json")
	cfgBytes, cfgReadErr := os.ReadFile(cfgPath)
	cfgExisted := cfgReadErr == nil
	if cfgReadErr != nil && !os.IsNotExist(cfgReadErr) {
		return UpdateResult{}, cfgReadErr
	}
	catalogs, err := loadConnectedCatalogs(homeDir, opts.Net)
	if err != nil {
		return UpdateResult{}, err
	}
	catByName, srcByName, idxCache := map[string]connectedCatalog{}, map[string]map[string]any{}, map[string]map[string]any{}
	for _, c := range catalogs {
		catByName[c.name], idxCache[c.name] = c, c.idx
		if c.obj != nil {
			srcByName[c.name] = c.obj
		}
	}
	var stagedPresets []stagedPresetPlan
	var removedPresets, uncommit []string
	var stagedApps []*stagedAppPlan
	var stagedIsMissing []bool
	abort := func() {
		for _, sp := range stagedApps {
			sp.cleanupStage()
		}
		_ = GCRevisions(homeDir, GCOptions{UncommittedPaths: uncommit})
	}
	stagedLock := deepCloneMap(preLock)
	stagedPM, prePM := stagedLock["presets"].(map[string]any), preLock["presets"].(map[string]any)
	stageP := func(cat connectedCatalog, pn string, pm map[string]any) error {
		var sp stagedPresetPlan
		if _, err := fetchPresetMeta(homeDir, cat.name, pn, pm, cat.obj, opts.Net, &sp); err != nil {
			abort()
			return err
		}
		if sp.uncommitPath != "" {
			uncommit = append(uncommit, sp.uncommitPath)
		}
		stagedPresets, stagedPM[sp.ref] = append(stagedPresets, sp), sp.entry
		res.UpdatedPresets = append(res.UpdatedPresets, sp.info)
		return nil
	}
	for _, k := range slices.Sorted(maps.Keys(prePM)) {
		parts := strings.SplitN(k, "/", 2)
		cat, ok := catByName[parts[0]]
		if len(parts) != 2 || parts[0] == "local" || !ok {
			continue
		}
		pMap, _ := cat.idx["presets"].(map[string]any)
		pm, found := pMap[parts[1]].(map[string]any)
		if !found {
			removedPresets = append(removedPresets, k)
			delete(stagedPM, k)
			continue
		}
		if incompat := checkPresetAppsCompat(cat.name, pm, cat.idx, currentVer); len(incompat) > 0 {
			res.SkippedIncompatible = append(res.SkippedIncompatible, incompat...)
			continue
		}
		if sErr := stageP(cat, parts[1], maps.Clone(pm)); sErr != nil {
			return UpdateResult{}, sErr
		}
	}

	toDeactivate := map[string]bool{}
	for _, removedRef := range removedPresets {
		toDeactivate[removedRef] = true
	}
	for _, cat := range catalogs {
		if cat.name != "official" {
			continue
		}
		pMap, _ := cat.idx["presets"].(map[string]any)
		for refKey := range preDefaultGlobal {
			if !strings.HasPrefix(refKey, "official/") {
				continue
			}
			pn := strings.TrimPrefix(refKey, "official/")
			if pm, ok := pMap[pn].(map[string]any); ok {
				if dg, _ := pm["default_global"].(bool); !dg {
					toDeactivate[refKey] = true
				}
			}
		}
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
			if incompat := checkPresetAppsCompat(cat.name, pm, cat.idx, currentVer); len(incompat) > 0 {
				res.SkippedIncompatible = append(res.SkippedIncompatible, incompat...)
				continue
			}
			if iErr := stageP(cat, pn, pm); iErr != nil {
				return UpdateResult{}, iErr
			}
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
			if iErr := stageP(cat, pn, pm); iErr != nil {
				return UpdateResult{}, iErr
			}
			newDefaultGlobalRefs = append(newDefaultGlobalRefs, core.PresetRef{App: cat.name, Name: pn, Enabled: &falseVal})
		}
	}

	stagedSnap, err := NewSnapshotFromMap(homeDir, stagedLock)
	if err != nil {
		abort()
		return UpdateResult{}, mktFromTrust(err)
	}
	lock := stagedSnap.RawClone()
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
			sp, iErr := stageAppFromIndex(homeDir, canon, im, cat.obj, InstallAppOptions{SourceName: cat.name, Net: opts.Net})
			if iErr != nil {
				abort()
				return UpdateResult{}, iErr
			}
			if sp.uncommit != "" {
				uncommit = append(uncommit, sp.uncommit)
			}
			stagedApps, stagedIsMissing = append(stagedApps, sp), append(stagedIsMissing, true)
			res.InstalledApps = append(res.InstalledApps, canon)
			break
		}
	}

	var updNames []string
	for _, nm := range slices.Sorted(maps.Keys(installedAppsMap)) {
		cur, _ := installedAppsMap[nm].(map[string]any)
		if sk := firstNonEmptyRT(strVal(cur["source"]), "official"); sk == "local" {
			res.SkippedLocal = append(res.SkippedLocal, nm)
		} else if _, has := catByName[sk]; has {
			updNames = append(updNames, nm)
		}
	}
	updStaged, updUnc, updUnch, updInc, uErr := stageInstalledAppUpdates(homeDir, updNames, installedAppsMap, preLock, srcByName, idxCache, currentVer, opts.Net, false)
	stagedApps, uncommit = append(stagedApps, updStaged...), append(uncommit, updUnc...)
	res.UnchangedApps, res.SkippedIncompatible = append(res.UnchangedApps, updUnch...), append(res.SkippedIncompatible, updInc...)
	if uErr != nil {
		abort()
		return UpdateResult{}, uErr
	}
	for _, sp := range updStaged {
		stagedIsMissing, res.UpdatedApps = append(stagedIsMissing, false), append(res.UpdatedApps, appResultMap(sp))
	}
	sort.Strings(res.UnchangedApps)
	sort.Strings(res.SkippedLocal)
	var prevSnap map[string]any
	committed := false
	if len(removedPresets) > 0 || len(stagedPresets) > 0 || len(stagedApps) > 0 {
		if _, err := UpdateAppsLock(homeDir, func(d map[string]any) error {
			prevSnap = deepCloneMap(d)
			pm, am := d["presets"].(map[string]any), d["apps"].(map[string]any)
			for _, rk := range removedPresets {
				if cur, _ := pm[rk].(map[string]any); strVal(cur["source"]) != "local" {
					delete(pm, rk)
				}
			}
			for _, sp := range stagedPresets {
				if cur, _ := pm[sp.ref].(map[string]any); strVal(cur["source"]) != "local" {
					pm[sp.ref] = sp.entry
				}
			}
			return applyStagedApps(homeDir, am, stagedApps, stagedIsMissing, false)
		}); err != nil {
			abort()
			return UpdateResult{}, mktFromTrust(err)
		}
		committed = true
	}
	rollbackUpdate := func() {
		if cfgExisted {
			_ = atomicWriteFile(cfgPath, cfgBytes, 0o600)
		} else {
			_ = os.Remove(cfgPath)
		}
		if committed && prevSnap != nil {
			_, _ = UpdateAppsLock(homeDir, func(d map[string]any) error {
				d["presets"], d["apps"] = prevSnap["presets"], prevSnap["apps"]
				return nil
			})
			_ = GCRevisions(homeDir, GCOptions{MinAge: DefaultGCMinAge})
		}
	}
	configChanged := false
	if len(toDeactivate) > 0 {
		rawHC, hcErr := loadHomeConfigRaw(homeDir)
		if hcErr != nil {
			rollbackUpdate()
			return UpdateResult{}, mktFromTrust(hcErr)
		}
		if rawPresets, ok := rawHC["presets"].([]any); ok && len(rawPresets) > 0 {
			filtered := make([]any, 0, len(rawPresets))
			dropped := false
			for _, item := range rawPresets {
				pm, ok := item.(map[string]any)
				if !ok {
					filtered = append(filtered, item)
					continue
				}
				pn := strings.TrimSpace(strVal(pm["name"]))
				ap := strings.TrimSpace(strVal(pm["app"]))
				if ap == "" {
					ap = "local"
				}
				if toDeactivate[ap+"/"+pn] {
					dropped = true
					continue
				}
				filtered = append(filtered, item)
			}
			if dropped {
				if _, hasVer := rawHC["version"]; !hasVer {
					rawHC["version"] = core.ConfigVersion
				}
				rawHC["presets"] = filtered
				if _, _, sErr := SaveHomeConfig(homeDir, rawHC); sErr != nil {
					rollbackUpdate()
					return UpdateResult{}, mktFromTrust(sErr)
				}
				configChanged = true
			}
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
		if len(activated) > 0 {
			configChanged = true
		}
	}

	if configChanged {
		if postLock, lErr := ReadAppsLock(homeDir); lErr == nil {
			if _, nextResolved, rErr := ResolveGlobalConfig(homeDir, postLock); rErr == nil {
				if hErr := ReconcileGlobalHarnesses(context.Background(), homeDir, prevApps, nextResolved.Apps); hErr != nil {
					res.Warnings = append(res.Warnings, "harness reconcile: "+hErr.Error())
				}
			}
		}
	}

	_ = GCRevisions(homeDir, GCOptions{})
	seenInc := map[string]bool{}
	dedupInc := make([]IncompatibleApp, 0, len(res.SkippedIncompatible))
	for _, inc := range res.SkippedIncompatible {
		key := fmt.Sprintf("%s|%s|%s|%d", inc.Name, inc.Source, inc.MinEngineVersion, inc.APIVersion)
		if seenInc[key] {
			continue
		}
		seenInc[key] = true
		dedupInc = append(dedupInc, inc)
	}
	res.SkippedIncompatible = dedupInc
	sort.Slice(res.SkippedIncompatible, func(i, j int) bool {
		return res.SkippedIncompatible[i].Name < res.SkippedIncompatible[j].Name
	})
	if len(res.SkippedIncompatible) > 0 {
		res.Advice = upgradeAdviceMsg
	}
	return res, nil
}
