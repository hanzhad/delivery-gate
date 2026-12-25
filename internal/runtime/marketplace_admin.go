package runtime

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

// CoreReleaseAPI is the default GitHub Releases endpoint for delivery-gate core upgrades.
const CoreReleaseAPI = "https://api.github.com/repos/hanzhad/delivery-gate/releases/latest"

// SetupOptions configures Setup behavior.
type SetupOptions struct {
	SourceURL string
	Apps      []string
	Net       MarketplaceNet
}

// SetupResult summarizes apps, presets, and activated global presets installed by Setup.
type SetupResult struct {
	OK                     bool
	Apps                   []string
	Presets                []string
	ActivatedGlobalPresets []string
}

// DoctorCheck records a single diagnostic check outcome.
type DoctorCheck struct {
	ID      string
	OK      bool
	Message string
}

// DoctorAction records a remediation action for a failed diagnostic check.
type DoctorAction struct {
	ID, Severity, Message, Command string
}

// DoctorResult summarizes home trust, lockfile, and binary diagnostics.
type DoctorResult struct {
	OK      bool
	Checks  []DoctorCheck
	Actions []DoctorAction
}

// UpgradeOptions configures Upgrade behavior.
type UpgradeOptions struct {
	CurrentVersion, CoreReleaseURL string
	DesktopBinPath                 string
	StateDir                       string
	CheckOnly                      bool
	BinaryOnly                     bool
	Net                            MarketplaceNet
	ReplaceFn        func(oldPath, newPath string) error
	OnBinaryUpgraded func(homeDir string) error
	OnProgress       func(stage, message string, percent int)
}

// UpgradeResult summarizes a core upgrade or read-only version check.
type UpgradeResult struct {
	OK                                      bool
	CurrentVersion, LatestVersion, Platform string
	UpdateAvailable                         bool
	BinaryOnly                              bool
	DesktopUpgraded                         bool
	RolledBack                              bool
	UpgradedApps                            []string
	AutoUpgradeApps                         []string
	BlockingApps                            []IncompatibleApp
	Advice                                  string
	Warnings                                []string
}

// ResolveCoreReleaseURL resolves the core release API URL with optional environment override.
func ResolveCoreReleaseURL(coreReleaseURL string, env map[string]string) (string, error) {
	envVal := strings.TrimSpace(os.Getenv("DELIVERY_GATE_RELEASE_URL"))
	if env != nil {
		envVal = strings.TrimSpace(env["DELIVERY_GATE_RELEASE_URL"])
	}
	raw := firstNonEmptyRT(strings.TrimSpace(coreReleaseURL), envVal)
	if raw == "" {
		return CoreReleaseAPI, nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", mktErr("TRUST_ERROR", fmt.Sprintf("bad release URL:%q", raw), err)
	}
	return raw, nil
}

// PruneOldFiles removes leftover *.old rotated binary files inside dir.
func PruneOldFiles(dir string) {
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return
	}
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, werr error) error {
		if werr == nil && !d.IsDir() && strings.HasSuffix(d.Name(), ".old") {
			_ = ClearReadonly(p)
			_ = os.Remove(p)
		}
		return nil
	})
}

func uniqueOldPath(dp string) string {
	pid, ts := os.Getpid(), time.Now().UnixNano()
	base := fmt.Sprintf("%s.%d.%d.old", dp, pid, ts)
	if !pathExists(base) {
		return base
	}
	for seq := 1; ; seq++ {
		cand := fmt.Sprintf("%s.%d.%d.%d.old", dp, pid, ts, seq)
		if !pathExists(cand) {
			return cand
		}
	}
}

func replaceFileWindowsSafe(srcPath, dstPath string, replaceFn func(oldPath, newPath string) error) error {
	if replaceFn == nil {
		replaceFn = os.Rename
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		return err
	}
	b, err := os.ReadFile(srcPath)
	if err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(dstPath), fmt.Sprintf(".tmp-%d-%s", os.Getpid(), filepath.Base(dstPath)))
	if err := os.WriteFile(tmp, b, 0o700); err != nil {
		return err
	}
	_ = ClearReadonly(dstPath)
	if err := replaceFn(tmp, dstPath); err != nil {
		if isFileLockError(err) {
			old := dstPath + ".old"
			if pathExists(old) {
				_ = ClearReadonly(old)
				_ = os.Remove(old)
			}
			rotated := false
			if !pathExists(old) {
				if rerr := replaceFn(dstPath, old); rerr == nil {
					rotated = true
				}
			}
			if !rotated {
				if rerr := replaceFn(dstPath, uniqueOldPath(dstPath)); rerr != nil {
					_ = ClearReadonly(tmp)
					_ = os.Remove(tmp)
					return rerr
				}
			}
			if rerr := replaceFn(tmp, dstPath); rerr != nil {
				_ = ClearReadonly(tmp)
				_ = os.Remove(tmp)
				return rerr
			}
		} else {
			_ = ClearReadonly(tmp)
			_ = os.Remove(tmp)
			return err
		}
	}
	ext := strings.ToLower(filepath.Ext(dstPath))
	_ = SetReadonly(dstPath, ext == ".exe" || ext == ".sh" || ext == "")
	return nil
}

// ReplaceTreeWindowsSafe atomically replaces files in dstDir from srcDir, rotating locked files to *.old on permission errors.
func ReplaceTreeWindowsSafe(srcDir, dstDir string, replaceFn func(oldPath, newPath string) error) error {
	if replaceFn == nil {
		replaceFn = os.Rename
	}
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		return err
	}
	PruneOldFiles(dstDir)
	return filepath.WalkDir(srcDir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return werr
		}
		rel, err := filepath.Rel(srcDir, p)
		if err != nil {
			return err
		}
		return replaceFileWindowsSafe(p, filepath.Join(dstDir, rel), replaceFn)
	})
}

func parseChecksum(stxt, aname string) string {
	for _, ln := range strings.Split(stxt, "\n") {
		fields := strings.Fields(strings.TrimSpace(ln))
		if len(fields) == 0 {
			continue
		}
		h := strings.ToLower(fields[0])
		if len(fields) == 1 {
			if trustHex64Re.MatchString(h) {
				return h
			}
			continue
		}
		fname := strings.TrimPrefix(strings.TrimLeft(fields[1], "*"), "./")
		if fname == aname {
			return h
		}
	}
	return ""
}

func autoEnableGlobalRequiredApps(homeDir string, reqApps []string) error {
	if len(reqApps) == 0 {
		return nil
	}
	lock, err := ReadAppsLock(homeDir)
	if err != nil {
		return mktFromTrust(err)
	}
	var globalReq []string
	for _, nm := range reqApps {
		mf, err := LoadVerifiedAppManifest(homeDir, nm, lock)
		if err != nil {
			return mktFromTrust(err)
		}
		scopes := []string{"project"}
		if scRaw, has := mf["scopes"]; has && scRaw != nil {
			if scopes, err = core.ValidateScopes(scRaw, "CONFIG_ERROR"); err != nil {
				return err
			}
		}
		if slices.Contains(scopes, "global") {
			globalReq = append(globalReq, nm)
		}
	}
	if len(globalReq) == 0 {
		return nil
	}
	rawHC, err := loadHomeConfigRaw(homeDir)
	if err != nil {
		return mktFromTrust(err)
	}
	appsMap, _ := rawHC["apps"].(map[string]any)
	if appsMap == nil {
		appsMap = map[string]any{}
	}
	isConfigured := func(nm string) bool {
		if _, exists := appsMap[nm]; exists {
			return true
		}
		for _, v := range appsMap {
			if vm, ok := v.(map[string]any); ok && strVal(vm["app"]) == nm {
				return true
			}
		}
		return false
	}
	changed := false
	for _, nm := range globalReq {
		if isConfigured(nm) {
			continue
		}
		appsMap[nm] = map[string]any{"enabled": true}
		changed = true
	}
	if !changed {
		return nil
	}
	if _, hasVer := rawHC["version"]; !hasVer {
		rawHC["version"] = core.ConfigVersion
	}
	rawHC["apps"] = appsMap
	if _, _, err := SaveHomeConfig(homeDir, rawHC); err != nil {
		return mktFromTrust(err)
	}
	return nil
}

func defaultGlobalPresetsFromIndex(idx map[string]any) []string {
	pMap, _ := idx["presets"].(map[string]any)
	if len(pMap) == 0 {
		return nil
	}
	var out []string
	for _, pn := range slices.Sorted(maps.Keys(pMap)) {
		meta, ok := pMap[pn].(map[string]any)
		if !ok {
			continue
		}
		dg, ok := meta["default_global"].(bool)
		if ok && dg {
			if name := strings.TrimSpace(pn); name != "" {
				out = append(out, name)
			}
		}
	}
	return out
}

func defaultGlobalDisabledPresetsFromIndex(idx map[string]any) []string {
	pMap, _ := idx["presets"].(map[string]any)
	if len(pMap) == 0 {
		return nil
	}
	var out []string
	for _, pn := range slices.Sorted(maps.Keys(pMap)) {
		meta, ok := pMap[pn].(map[string]any)
		if !ok {
			continue
		}
		if dg, ok := meta["default_global"].(bool); ok && dg {
			continue
		}
		dgd, ok := meta["default_global_disabled"].(bool)
		if ok && dgd {
			if name := strings.TrimSpace(pn); name != "" {
				out = append(out, name)
			}
		}
	}
	return out
}

func collectPresetAppRefs(homeDir, prov, pn string, lockData map[string]any) ([]string, error) {
	var collected []string
	seenApps := map[string]bool{}
	var walk func(ap, nm string, depth int, stack []core.PresetRef) error
	walk = func(ap, nm string, depth int, stack []core.PresetRef) error {
		ref := core.PresetRef{App: ap, Name: nm}
		if depth > core.MaxPresetDepth || slices.ContainsFunc(stack, func(s core.PresetRef) bool { return s.Key() == ref.Key() }) {
			return nil
		}
		pd, err := LoadVerifiedPreset(homeDir, ap, nm, lockData, nil)
		if err != nil {
			return mktFromTrust(err)
		}
		nextStack := append(append([]core.PresetRef(nil), stack...), ref)
		if subPresets, ok := pd["presets"].([]any); ok {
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
				if err := walk(subProv, subName, depth+1, nextStack); err != nil {
					return err
				}
			}
		}
		if reqs, ok := pd["requires_apps"].([]any); ok {
			for _, item := range reqs {
				if appName := strings.TrimSpace(strVal(item)); appName != "" && !seenApps[appName] {
					seenApps[appName] = true
					collected = append(collected, appName)
				}
			}
		}
		if appsMap, ok := pd["apps"].(map[string]any); ok {
			for _, id := range slices.Sorted(maps.Keys(appsMap)) {
				appName := strings.TrimSpace(id)
				if cfgMap, ok := appsMap[id].(map[string]any); ok {
					if explicit := strings.TrimSpace(strVal(cfgMap["app"])); explicit != "" {
						appName = explicit
					}
				}
				if appName != "" && !seenApps[appName] {
					seenApps[appName] = true
					collected = append(collected, appName)
				}
			}
		}
		return nil
	}
	if err := walk(prov, pn, 1, nil); err != nil {
		return nil, err
	}
	return collected, nil
}

func autoActivateDefaultGlobalPresets(homeDir string, refs []core.PresetRef) ([]string, error) {
	if len(refs) == 0 {
		return nil, nil
	}
	rawHC, err := loadHomeConfigRaw(homeDir)
	if err != nil {
		return nil, mktFromTrust(err)
	}
	present := map[string]bool{}
	var presetsSlice []any
	if rawPresets, ok := rawHC["presets"].([]any); ok {
		presetsSlice = append(presetsSlice, rawPresets...)
		for _, item := range rawPresets {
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
			present[ap+"/"+pn] = true
		}
	}
	if len(presetsSlice) > 0 {
		if _, resolved, rErr := ResolveGlobalConfig(homeDir, nil); rErr == nil {
			for _, pr := range resolved.Presets {
				present[pr.App+"/"+pr.Name] = true
			}
		}
	}
	var activated []string
	changed := false
	for _, ref := range refs {
		key := ref.App + "/" + ref.Name
		if present[key] {
			continue
		}
		entry := map[string]any{"app": ref.App, "name": ref.Name}
		if ref.Enabled != nil && !*ref.Enabled {
			entry["enabled"] = false
		} else {
			activated = append(activated, key)
		}
		presetsSlice = append(presetsSlice, entry)
		present[key] = true
		changed = true
	}
	if !changed {
		return activated, nil
	}
	if _, hasVer := rawHC["version"]; !hasVer {
		rawHC["version"] = core.ConfigVersion
	}
	rawHC["presets"] = presetsSlice
	if _, _, err := SaveHomeConfig(homeDir, rawHC); err != nil {
		return nil, mktFromTrust(err)
	}
	return activated, nil
}

// Setup initializes homeDir, verifies home trust, installs seed and default_global presets, installs required, preset-referenced, and default or requested apps, auto-enables global required apps, and activates default_global presets.
func Setup(homeDir string, opts SetupOptions) (SetupResult, error) {
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		return SetupResult{}, err
	}
	if err := VerifyHomeEnv(homeDir); err != nil {
		return SetupResult{}, mktFromTrust(err)
	}
	if err := AssertTrustedPath(homeDir, homeDir, true, nil); err != nil {
		return SetupResult{}, mktFromTrust(err)
	}
	offIdx, err := loadSourceIndex(nil, opts.Net)
	if err != nil {
		return SetupResult{}, err
	}
	var installedPresets []string
	var defaultGlobalRefs []core.PresetRef
	installSeeds := func(prov string, idx, src map[string]any, fallbackAll bool) error {
		pMap, _ := idx["presets"].(map[string]any)
		var names []string
		seen := map[string]bool{}
		addName := func(pn string) {
			pn = strings.TrimSpace(pn)
			if pn == "" || seen[pn] {
				return
			}
			seen[pn] = true
			names = append(names, pn)
		}
		if defs, ok := idx["default_presets"].([]any); ok && len(defs) > 0 {
			for _, d := range defs {
				addName(strVal(d))
			}
		} else if fallbackAll {
			for _, pn := range slices.Sorted(maps.Keys(pMap)) {
				addName(pn)
			}
		}
		dgNames := defaultGlobalPresetsFromIndex(idx)
		for _, pn := range dgNames {
			addName(pn)
		}
		dgdNames := defaultGlobalDisabledPresetsFromIndex(idx)
		for _, pn := range dgdNames {
			addName(pn)
		}
		for _, pn := range names {
			pm, ok := pMap[pn].(map[string]any)
			if !ok {
				continue
			}
			ent, err := installPresetFromMeta(homeDir, prov, pn, pm, src, opts.Net)
			if err != nil {
				return err
			}
			installedPresets = append(installedPresets, ent.Ref)
		}
		for _, pn := range dgNames {
			if _, ok := pMap[pn].(map[string]any); ok {
				defaultGlobalRefs = append(defaultGlobalRefs, core.PresetRef{App: prov, Name: pn})
			}
		}
		falseVal := false
		for _, pn := range dgdNames {
			if _, ok := pMap[pn].(map[string]any); ok {
				defaultGlobalRefs = append(defaultGlobalRefs, core.PresetRef{App: prov, Name: pn, Enabled: &falseVal})
			}
		}
		return nil
	}
	if err := installSeeds("official", offIdx, nil, false); err != nil {
		return SetupResult{}, err
	}
	if strings.TrimSpace(opts.SourceURL) != "" {
		spec, err := AddSource(homeDir, opts.SourceURL, "", "main")
		if err != nil {
			return SetupResult{}, err
		}
		var repoVal any
		if spec.Repo != nil {
			repoVal = *spec.Repo
		}
		srcObj := map[string]any{"name": spec.Name, "url": spec.URL, "repo": repoVal, "ref": spec.Ref, "auth": spec.Auth}
		sIdx, err := loadSourceIndex(srcObj, opts.Net)
		if err != nil {
			return SetupResult{}, err
		}
		if err := installSeeds(spec.Name, sIdx, srcObj, true); err != nil {
			return SetupResult{}, err
		}
	}
	reqSet := map[string]bool{}
	var reqApps []string
	addReq := func(nm string) {
		if nm == "" || reqSet[nm] {
			return
		}
		if _, _, found := lookupIndexApp(offIdx, nm); found {
			reqSet[nm] = true
			reqApps = append(reqApps, nm)
		}
	}
	if reqs, ok := offIdx["required_apps"].([]any); ok {
		for _, item := range reqs {
			addReq(strings.TrimSpace(strVal(item)))
		}
	}
	if appsMap, ok := offIdx["apps"].(map[string]any); ok {
		for _, nm := range slices.Sorted(maps.Keys(appsMap)) {
			if meta, ok := appsMap[nm].(map[string]any); ok && meta["required"] == true {
				addReq(strings.TrimSpace(nm))
			}
		}
	}
	var want []string
	wantSeen := map[string]bool{}
	addWant := func(nm string) {
		nm = strings.TrimSpace(nm)
		if nm == "" || wantSeen[nm] {
			return
		}
		wantSeen[nm] = true
		want = append(want, nm)
	}
	if len(opts.Apps) > 0 {
		for _, nm := range opts.Apps {
			addWant(nm)
		}
	} else if defs, ok := offIdx["default_apps"].([]any); ok {
		for _, item := range defs {
			if nm := strings.TrimSpace(strVal(item)); nm != "" {
				if _, _, found := lookupIndexApp(offIdx, nm); found {
					addWant(nm)
				}
			}
		}
	}
	for _, nm := range reqApps {
		addWant(nm)
	}
	if len(defaultGlobalRefs) > 0 {
		lockData, err := ReadAppsLock(homeDir)
		if err != nil {
			return SetupResult{}, mktFromTrust(err)
		}
		for _, ref := range defaultGlobalRefs {
			presetApps, err := collectPresetAppRefs(homeDir, ref.App, ref.Name, lockData)
			if err != nil {
				return SetupResult{}, err
			}
			for _, nm := range presetApps {
				addWant(nm)
			}
		}
	}
	var installedApps []string
	for _, nm := range want {
		ent, err := InstallApp(homeDir, nm, InstallAppOptions{Net: opts.Net})
		if err != nil {
			return SetupResult{}, err
		}
		installedApps = append(installedApps, strVal(ent["name"]))
	}
	if err := autoEnableGlobalRequiredApps(homeDir, reqApps); err != nil {
		return SetupResult{}, err
	}
	activated, err := autoActivateDefaultGlobalPresets(homeDir, defaultGlobalRefs)
	if err != nil {
		return SetupResult{}, err
	}
	postLock, err := ReadAppsLock(homeDir)
	if err != nil {
		return SetupResult{}, mktFromTrust(err)
	}
	_, resolved, err := ResolveGlobalConfig(homeDir, postLock)
	if err != nil {
		return SetupResult{}, err
	}
	if err := ReconcileGlobalHarnesses(context.Background(), homeDir, nil, resolved.Apps); err != nil {
		return SetupResult{}, err
	}
	return SetupResult{
		OK:                     true,
		Apps:                   installedApps,
		Presets:                installedPresets,
		ActivatedGlobalPresets: activated,
	}, nil
}

// Doctor verifies home trust, global env cleanliness, lockfile integrity, installed apps, presets, and binary presence.
func Doctor(homeDir string) DoctorResult {
	var checks []DoctorCheck
	var actions []DoctorAction
	add := func(id string, ok bool, msg, sev, cmd string) {
		checks = append(checks, DoctorCheck{ID: id, OK: ok, Message: msg})
		if !ok {
			actions = append(actions, DoctorAction{ID: id, Severity: sev, Message: msg, Command: cmd})
		}
	}
	binName := "delivery-gate"
	if goruntime.GOOS == "windows" {
		binName = "delivery-gate.exe"
	}
	bx := filepath.Join(homeDir, "bin", binName)
	st, err := os.Stat(bx)
	binOK := err == nil && st.Mode().IsRegular()
	if binOK {
		add("binary", true, "binary at "+bx, "warn", "")
	} else {
		add("binary", false, "binary missing", "warn", "delivery-gate upgrade")
	}
	if err := VerifyHomeEnv(homeDir); err != nil {
		cmd := "Remove or fix global .env in DELIVERY_GATE_HOME"
		if strings.Contains(err.Error(), "0600") {
			cmd = "chmod 600 " + filepath.Join(homeDir, ".env")
		}
		add("home_env", false, err.Error(), "error", cmd)
	} else {
		add("home_env", true, "global .env valid", "error", "")
	}
	if err := AssertTrustedPath(homeDir, homeDir, true, nil); err != nil {
		add("home_trust", false, err.Error(), "error", "Move DELIVERY_GATE_HOME outside git checkouts and project configs")
	} else {
		add("home_trust", true, "home path trusted", "error", "")
	}
	lock, err := ReadAppsLock(homeDir)
	if err != nil {
		add("lockfile", false, err.Error(), "error", "delivery-gate setup --json")
	} else {
		appsMap, _ := lock["apps"].(map[string]any)
		presetsMap, _ := lock["presets"].(map[string]any)
		var vErr error
		for _, an := range slices.Sorted(maps.Keys(appsMap)) {
			if _, vErr = VerifyInstalledApp(homeDir, an, lock); vErr != nil {
				break
			}
		}
		if vErr == nil {
			for _, pk := range slices.Sorted(maps.Keys(presetsMap)) {
				parts := strings.SplitN(pk, "/", 2)
				if len(parts) == 2 {
					if _, vErr = VerifyInstalledPreset(homeDir, parts[0], parts[1], lock, nil); vErr != nil {
						break
					}
				}
			}
		}
		if vErr != nil {
			add("lockfile", false, vErr.Error(), "error", "delivery-gate setup --json")
		} else {
			add("lockfile", true, fmt.Sprintf("%d apps, %d presets verified", len(appsMap), len(presetsMap)), "error", "")
		}
	}
	var hcErr error
	var gCfg core.ProjectConfig
	if lock != nil {
		_, gCfg, hcErr = ResolveGlobalConfig(homeDir, lock)
	} else {
		_, hcErr = LoadHomeConfig(homeDir)
	}
	if hcErr != nil {
		add("home_config", false, hcErr.Error(), "error", "Fix $DELIVERY_GATE_HOME/config.json or run 'delivery-gate config set -g --stdin-json'")
	} else {
		add("home_config", true, "home config valid", "error", "")
	}
	if lock != nil {
		hc, _ := LoadHomeConfig(homeDir)
		harnesses, _ := installedHarnesses(homeDir, lock, hc.Harnesses)
		appsMap, _ := lock["apps"].(map[string]any)
		skillApps := slices.Sorted(maps.Keys(appsMap))
		_, capWarns, _, hDrift, hErrs := checkSkillCapabilitiesForHarnesses(context.Background(), homeDir, lock, skillApps, harnesses)
		for _, hName := range harnesses {
			if hErr := hErrs[hName]; hErr != nil {
				add("capabilities:"+hName, false, hErr.Error(), "error", "delivery-gate app update")
			} else if dr := hDrift[hName]; len(dr) > 0 {
				add("capability_drift:"+hName, false, fmt.Sprintf("harness %s undeclared capabilities: %s", hName, strings.Join(dr, ", ")), "warn", "")
			}
		}
		for _, w := range capWarns {
			add("capabilities", false, w, "warn", "")
		}
		if hcErr == nil {
			checkGlobalHarnessStatuses(homeDir, gCfg.Apps, add)
		}
	}
	ok := !slices.ContainsFunc(actions, func(a DoctorAction) bool { return a.Severity != "warn" })
	return DoctorResult{OK: ok, Checks: checks, Actions: actions}
}

const (
	desktopReleaseAsset = "delivery-gate-desktop-windows-amd64.zip"
	desktopBinaryName   = "delivery-gate-desktop.exe"
)

func selectCLIReleaseAsset(assets map[string]map[string]any, plat string) string {
	plat = strings.ToLower(strings.TrimSpace(plat))
	if plat == "" {
		return ""
	}
	prefix := "delivery-gate-" + plat
	for _, nm := range slices.Sorted(maps.Keys(assets)) {
		low := strings.ToLower(nm)
		if low == prefix+".zip" || low == prefix+".tar.gz" || low == prefix+".tgz" {
			return nm
		}
	}
	return ""
}

func resolveDesktopBinPath(override string) string {
	if trimmed := strings.TrimSpace(override); trimmed != "" {
		return trimmed
	}
	if goruntime.GOOS != "windows" {
		return ""
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		if strings.EqualFold(filepath.Base(exe), desktopBinaryName) {
			return exe
		}
		sibling := filepath.Join(filepath.Dir(exe), desktopBinaryName)
		if st, err := os.Stat(sibling); err == nil && st.Mode().IsRegular() {
			return sibling
		}
	}
	if userHome, err := os.UserHomeDir(); err == nil && userHome != "" {
		localBin := filepath.Join(userHome, ".local", "bin", desktopBinaryName)
		if st, err := os.Stat(localBin); err == nil && st.Mode().IsRegular() {
			return localBin
		}
	}
	return ""
}

func findExtractedFile(dir, targetName string) (string, bool) {
	direct := filepath.Join(dir, targetName)
	if st, err := os.Stat(direct); err == nil && st.Mode().IsRegular() {
		return direct, true
	}
	var found string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return nil
		}
		if strings.EqualFold(d.Name(), targetName) {
			found = p
			return filepath.SkipAll
		}
		return nil
	})
	return found, found != ""
}

func stageInstalledDesktopBinary(desktopPath, tmpDir string, assets map[string]map[string]any, sumName string, sumBytes []byte, opts UpgradeOptions) (string, error) {
	if desktopPath == "" {
		return "", nil
	}
	st, err := os.Stat(desktopPath)
	if err != nil || !st.Mode().IsRegular() {
		return "", nil
	}
	desktopAsset, ok := assets[desktopReleaseAsset]
	if !ok {
		return "", nil
	}
	exp := ""
	if sumName != "" && !strings.HasSuffix(sumName, ".sha256") {
		exp = parseChecksum(string(sumBytes), desktopReleaseAsset)
	}
	if exp == "" {
		for _, cand := range []string{desktopReleaseAsset + ".sha256", "SHA256SUMS.txt", "SHA256SUMS", "checksums.txt"} {
			if cand == sumName {
				continue
			}
			if sumAsset, exists := assets[cand]; exists {
				rawSums, err := mktHTTPGet(strVal(sumAsset["browser_download_url"]), opts.Net, 30*time.Second)
				if err != nil {
					return "", err
				}
				exp = parseChecksum(string(rawSums), desktopReleaseAsset)
				if exp != "" {
					break
				}
			}
		}
	}
	ab, err := mktHTTPGet(strVal(desktopAsset["browser_download_url"]), opts.Net, 30*time.Second)
	if err != nil {
		return "", err
	}
	if _, err := verifyDataSHA256(ab, exp, desktopReleaseAsset); err != nil {
		return "", err
	}
	arc := filepath.Join(tmpDir, desktopReleaseAsset)
	stg := filepath.Join(tmpDir, "desktop-stg")
	if err := os.WriteFile(arc, ab, 0o600); err != nil {
		return "", err
	}
	if _, err := SafeExtractArchive(arc, stg); err != nil {
		return "", mktFromTrust(err)
	}
	extracted, found := findExtractedFile(stg, desktopBinaryName)
	if !found {
		return "", mktErr("TAMPER_DETECTED", "missing desktop binary in archive", nil)
	}
	return extracted, nil
}

// Upgrade checks for or installs a verified core release archive and updates non-local installed apps.
func Upgrade(homeDir string, opts UpgradeOptions) (UpgradeResult, error) {
	reportUpgradeProgress(opts.OnProgress, "checking", "Checking latest release...", 10)
	relURL, err := ResolveCoreReleaseURL(opts.CoreReleaseURL, nil)
	if err != nil {
		return UpgradeResult{}, err
	}
	rawRel, err := mktHTTPGet(relURL, opts.Net, 30*time.Second)
	if err != nil {
		return UpgradeResult{}, err
	}
	rel, err := parseJSONObject(rawRel, "release", "BLOCKED_INFRA")
	if err != nil {
		return UpgradeResult{}, err
	}
	latest := strings.TrimPrefix(strings.TrimSpace(strVal(rel["tag_name"])), "v")
	plat := CurrentPlatform("", "")
	reportUpgradeProgress(opts.OnProgress, "preflight", "Checking compatibility...", 20)
	autoUp, blocking, advice := preflightUpgradeCompat(homeDir, latest, opts.Net)
	if opts.CheckOnly {
		return UpgradeResult{
			OK:              len(blocking) == 0,
			CurrentVersion:  opts.CurrentVersion,
			LatestVersion:   latest,
			UpdateAvailable: latest != "" && latest != opts.CurrentVersion,
			Platform:        plat,
			AutoUpgradeApps: autoUp,
			BlockingApps:    blocking,
			Advice:          advice,
		}, nil
	}
	if len(blocking) > 0 {
		return UpgradeResult{
			OK:              false,
			CurrentVersion:  opts.CurrentVersion,
			LatestVersion:   latest,
			UpdateAvailable: latest != "" && latest != opts.CurrentVersion,
			Platform:        plat,
			AutoUpgradeApps: autoUp,
			BlockingApps:    blocking,
			Advice:          advice,
		}, mktErr("INCOMPATIBLE_APP", advice, nil)
	}
	binDir := filepath.Join(homeDir, "bin")
	PruneOldFiles(binDir)
	assets := map[string]map[string]any{}
	if rawAssets, ok := rel["assets"].([]any); ok {
		for _, item := range rawAssets {
			if m, ok := item.(map[string]any); ok {
				if nm := strVal(m["name"]); nm != "" {
					if _, err := trustID(nm, "asset", "TAMPER_DETECTED"); err != nil {
						return UpgradeResult{}, mktFromTrust(err)
					}
					assets[nm] = m
				}
			}
		}
	}
	aname := selectCLIReleaseAsset(assets, plat)
	if aname == "" {
		return UpgradeResult{}, mktErr("BLOCKED_INFRA", "no archive:"+plat, nil)
	}
	if _, err := trustID(aname, "asset", "TAMPER_DETECTED"); err != nil {
		return UpgradeResult{}, mktFromTrust(err)
	}
	sname := ""
	for _, cand := range []string{aname + ".sha256", "SHA256SUMS.txt", "SHA256SUMS", "checksums.txt"} {
		if _, ok := assets[cand]; ok {
			sname = cand
			break
		}
	}
	if sname == "" {
		return UpgradeResult{}, mktErr("TAMPER_DETECTED", "missing sha256 asset", nil)
	}
	reportUpgradeProgress(opts.OnProgress, "downloading", "Downloading release...", 35)
	sBytes, err := mktHTTPGet(strVal(assets[sname]["browser_download_url"]), opts.Net, 30*time.Second)
	if err != nil {
		return UpgradeResult{}, err
	}
	exp := parseChecksum(string(sBytes), aname)
	ab, err := mktHTTPGet(strVal(assets[aname]["browser_download_url"]), opts.Net, 30*time.Second)
	if err != nil {
		return UpgradeResult{}, err
	}
	reportUpgradeProgress(opts.OnProgress, "verifying", "Verifying checksum...", 55)
	if _, err := verifyDataSHA256(ab, exp, aname); err != nil {
		return UpgradeResult{}, err
	}
	tmp, err := os.MkdirTemp("", "dg-upgrade-*")
	if err != nil {
		return UpgradeResult{}, err
	}
	defer func() { _ = ClearReadonlyTree(tmp); _ = os.RemoveAll(tmp) }()
	arc, stg := filepath.Join(tmp, aname), filepath.Join(tmp, "stg")
	if err := os.WriteFile(arc, ab, 0o600); err != nil {
		return UpgradeResult{}, err
	}
	reportUpgradeProgress(opts.OnProgress, "extracting", "Extracting release...", 65)
	if _, err := SafeExtractArchive(arc, stg); err != nil {
		return UpgradeResult{}, mktFromTrust(err)
	}
	desktopTarget := resolveDesktopBinPath(opts.DesktopBinPath)
	stagedDesktop, err := stageInstalledDesktopBinary(desktopTarget, tmp, assets, sname, sBytes, opts)
	if err != nil {
		return UpgradeResult{}, err
	}
	backupDir := filepath.Join(tmp, "backup")
	binExisted, err := backupDirContents(binDir, filepath.Join(backupDir, "bin"))
	if err != nil {
		return UpgradeResult{}, err
	}
	lockPath := filepath.Join(homeDir, "apps.lock.json")
	lockBytes, lockErr := os.ReadFile(lockPath)
	lockExisted := lockErr == nil
	desktopBackup := ""
	if stagedDesktop != "" {
		desktopBackup = filepath.Join(backupDir, desktopBinaryName)
		if err := copyRegularFile(desktopTarget, desktopBackup, 0o700); err != nil {
			desktopBackup = ""
		}
	}
	reportUpgradeProgress(opts.OnProgress, "installing", "Installing binaries...", 80)
	if err := ReplaceTreeWindowsSafe(stg, binDir, opts.ReplaceFn); err != nil {
		return UpgradeResult{}, err
	}
	if stagedDesktop != "" {
		if err := replaceFileWindowsSafe(stagedDesktop, desktopTarget, opts.ReplaceFn); err != nil {
			restoreUpgradeBackup(homeDir, binDir, backupDir, binExisted, lockBytes, lockExisted, desktopTarget, desktopBackup, opts.ReplaceFn)
			return UpgradeResult{RolledBack: true}, fmt.Errorf("upgrade rolled back after desktop binary replace failure: %w", err)
		}
	}
	if opts.BinaryOnly {
		reportUpgradeProgress(opts.OnProgress, "done", "Upgrade complete.", 100)
		return UpgradeResult{
			OK: true, CurrentVersion: opts.CurrentVersion, LatestVersion: latest,
			Platform: plat, BinaryOnly: true, DesktopUpgraded: stagedDesktop != "", AutoUpgradeApps: autoUp, Warnings: runUpgradeHook(opts.OnBinaryUpgraded, homeDir),
		}, nil
	}
	reportUpgradeProgress(opts.OnProgress, "updating_apps", "Updating installed apps...", 90)
	upRes, err := Update(homeDir, UpdateOptions{CurrentVersion: latest, StateDir: opts.StateDir, Net: opts.Net})
	if err != nil {
		restoreUpgradeBackup(homeDir, binDir, backupDir, binExisted, lockBytes, lockExisted, desktopTarget, desktopBackup, opts.ReplaceFn)
		return UpgradeResult{
			OK:              false,
			CurrentVersion:  opts.CurrentVersion,
			LatestVersion:   latest,
			Platform:        plat,
			RolledBack:      true,
			AutoUpgradeApps: autoUp,
		}, fmt.Errorf("upgrade rolled back after post-upgrade update failure: %w", err)
	}
	upgraded := make([]string, 0, len(upRes.InstalledApps)+len(upRes.UpdatedApps))
	upgraded = append(upgraded, upRes.InstalledApps...)
	for _, u := range upRes.UpdatedApps {
		upgraded = append(upgraded, strVal(u["name"]))
	}
	reportUpgradeProgress(opts.OnProgress, "done", "Upgrade complete.", 100)
	return UpgradeResult{
		OK: true, CurrentVersion: opts.CurrentVersion, LatestVersion: latest,
		Platform: plat, DesktopUpgraded: stagedDesktop != "", UpgradedApps: upgraded, AutoUpgradeApps: autoUp, Warnings: runUpgradeHook(opts.OnBinaryUpgraded, homeDir),
	}, nil
}

func reportUpgradeProgress(fn func(stage, message string, percent int), stage, msg string, pct int) {
	if fn != nil {
		fn(stage, msg, pct)
	}
}

func runUpgradeHook(fn func(string) error, homeDir string) []string {
	if fn == nil {
		return nil
	}
	if err := fn(homeDir); err != nil {
		return []string{err.Error()}
	}
	return nil
}

func checkGlobalHarnessStatuses(homeDir string, apps []core.AppBinding, add func(id string, ok bool, msg, sev, cmd string)) {
	var enabled []core.AppBinding
	seen := map[string]bool{}
	for _, b := range apps {
		if !b.Enabled || !slices.Contains(b.Provides, "harness") {
			continue
		}
		name := strings.TrimSpace(firstNonEmptyRT(b.App, b.ID))
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		enabled = append(enabled, b)
	}
	if len(enabled) == 0 {
		return
	}
	tCtx, cancel := context.WithTimeout(context.Background(), harnessRPCTimeout)
	defer cancel()
	host := NewAppHost(AppHostConfig{HomeDir: homeDir, Timeout: harnessRPCTimeout, Resolver: resolveVerifiedApp})
	defer host.Close()
	for _, b := range enabled {
		name := strings.TrimSpace(firstNonEmptyRT(b.App, b.ID))
		defaultCmd := "delivery-gate harness install --harness " + name
		res, err := host.Call(tCtx, name, b.Options, "harness.status", map[string]any{}, CallOptions{Timeout: harnessRPCTimeout})
		if err != nil {
			add("harness_status:"+name, false, fmt.Sprintf("harness %s status check failed: %v", name, err), "warn", defaultCmd)
			continue
		}
		rm, ok := res.(map[string]any)
		if !ok {
			add("harness_status:"+name, true, fmt.Sprintf("harness %s status ok", name), "warn", "")
			continue
		}
		remediation := firstNonEmptyRT(strings.TrimSpace(strVal(rm["remediation"])), defaultCmd)
		if installed, has := rm["installed"].(bool); has && !installed {
			add("harness_status:"+name, false, fmt.Sprintf("harness %s is not installed", name), "warn", remediation)
			continue
		}
		var issues []string
		for _, it := range toStringSlice(rm["issues"]) {
			if it = strings.TrimSpace(it); it != "" && !slices.Contains(issues, it) {
				issues = append(issues, it)
			}
		}
		if st := strings.TrimSpace(strVal(rm["status"])); st != "" && st != "OK" && !strings.EqualFold(st, "ok") && !slices.Contains(issues, st) {
			issues = append(issues, st)
		}
		if len(issues) > 0 {
			add("harness_status:"+name, false, fmt.Sprintf("harness %s status: %s", name, strings.Join(issues, ", ")), "warn", remediation)
			continue
		}
		add("harness_status:"+name, true, fmt.Sprintf("harness %s installed", name), "warn", "")
	}
}
