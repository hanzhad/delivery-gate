package runtime

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

func loadInstalledAppMeta(homeDir, name string, lockEnt map[string]any) map[string]any {
	mfPath := filepath.Join(resolveAppDirFromEntry(homeDir, name, lockEnt), "app.json")
	if raw, err := os.ReadFile(mfPath); err == nil {
		if mf, perr := parseJSONObject(raw, "manifest:"+name, "CONFIG_ERROR"); perr == nil {
			return mf
		}
	}
	return lockEnt
}

func loadInstalledPresetMeta(homeDir string, lockEnt map[string]any) map[string]any {
	rawPath := strings.TrimSpace(strVal(lockEnt["path"]))
	if relPath, err := trustRel(rawPath, "preset"); err == nil {
		if raw, err := os.ReadFile(filepath.Join(homeDir, filepath.FromSlash(relPath))); err == nil {
			if pm, perr := parseJSONObject(raw, "preset:"+relPath, "CONFIG_ERROR"); perr == nil {
				return pm
			}
		}
	}
	return lockEnt
}

func formatUpgradeBlockAdvice(blocking []IncompatibleApp) string {
	if len(blocking) == 0 {
		return ""
	}
	names := make([]string, 0, len(blocking))
	for _, b := range blocking {
		names = append(names, b.Name)
	}
	return fmt.Sprintf(
		"Disable or remove blocking app(s) (%s), or wait for a compatible update before retrying 'delivery-gate upgrade'.",
		strings.Join(names, ", "),
	)
}

func preflightUpgradeCompat(homeDir, targetVersion string, netCfg MarketplaceNet) (autoUpgrade []string, blocking []IncompatibleApp, advice string) {
	lock, err := ReadAppsLock(homeDir)
	if err != nil {
		return nil, nil, ""
	}
	apps, _ := lock["apps"].(map[string]any)
	presets, _ := lock["presets"].(map[string]any)
	if len(apps) == 0 && len(presets) == 0 {
		return nil, nil, ""
	}

	srcByName := map[string]map[string]any{}
	if sources, serr := LoadSources(homeDir); serr == nil {
		for _, s := range sources {
			if sn := strings.TrimSpace(strVal(s["name"])); sn != "" {
				srcByName[sn] = s
			}
		}
	}
	idxCache := map[string]map[string]any{}
	idxFailed := map[string]bool{}
	loadIdx := func(srcKey string) (map[string]any, bool) {
		if srcKey == "local" || netCfg.Offline || idxFailed[srcKey] {
			return nil, false
		}
		if idx, ok := idxCache[srcKey]; ok {
			return idx, true
		}
		var so map[string]any
		if srcKey != "official" {
			so = srcByName[srcKey]
			if so == nil {
				idxFailed[srcKey] = true
				return nil, false
			}
		}
		loaded, lerr := loadSourceIndex(so, netCfg)
		if lerr != nil {
			idxFailed[srcKey] = true
			return nil, false
		}
		idxCache[srcKey] = loaded
		return loaded, true
	}

	for _, nm := range slices.Sorted(maps.Keys(apps)) {
		cur, _ := apps[nm].(map[string]any)
		srcKey := firstNonEmptyRT(strings.TrimSpace(strVal(cur["source"])), "official")
		meta := loadInstalledAppMeta(homeDir, nm, cur)
		compat, info := checkCatalogAppCompat(nm, srcKey, meta, targetVersion)
		if compat {
			continue
		}
		if srcKey != "local" {
			if idx, ok := loadIdx(srcKey); ok {
				if canon, im, found := lookupIndexApp(idx, nm); found {
					if idxCompat, _ := checkCatalogAppCompat(canon, srcKey, im, targetVersion); idxCompat {
						autoUpgrade = append(autoUpgrade, nm)
						continue
					}
				}
			}
		}
		blocking = append(blocking, info)
	}

	for _, ref := range slices.Sorted(maps.Keys(presets)) {
		cur, _ := presets[ref].(map[string]any)
		srcKey := firstNonEmptyRT(strings.TrimSpace(strVal(cur["source"])), "preset")
		meta := loadInstalledPresetMeta(homeDir, cur)
		if compat, info := checkCatalogAppCompat(ref, srcKey, meta, targetVersion); !compat {
			blocking = append(blocking, info)
		}
	}

	sort.Strings(autoUpgrade)
	sort.Slice(blocking, func(i, j int) bool {
		return blocking[i].Name < blocking[j].Name
	})
	advice = formatUpgradeBlockAdvice(blocking)
	return autoUpgrade, blocking, advice
}

func copyRegularFile(src, dst string, mode os.FileMode) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	return os.WriteFile(dst, data, mode)
}

func backupDirContents(srcDir, dstDir string) (bool, error) {
	st, err := os.Stat(srcDir)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if !st.IsDir() {
		return false, nil
	}
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		return false, err
	}
	err = filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || p == srcDir {
			return werr
		}
		rel, err := filepath.Rel(srcDir, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dstDir, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		if d.Type().IsRegular() {
			info, ierr := d.Info()
			mode := os.FileMode(0o700)
			if ierr == nil {
				mode = info.Mode().Perm()
			}
			return copyRegularFile(p, target, mode)
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return true, nil
}

func restoreUpgradeBackup(homeDir, binDir, backupDir string, binExisted bool, lockBytes []byte, lockExisted bool, desktopTarget, desktopBackup string, replaceFn func(oldPath, newPath string) error) {
	if binExisted {
		_ = ReplaceTreeWindowsSafe(filepath.Join(backupDir, "bin"), binDir, replaceFn)
	} else {
		_ = ClearReadonlyTree(binDir)
		_ = os.RemoveAll(binDir)
	}
	if desktopTarget != "" && desktopBackup != "" {
		_ = replaceFileWindowsSafe(desktopBackup, desktopTarget, replaceFn)
	}
	if lockExisted {
		if lockDoc, perr := parseJSONObject(lockBytes, "apps.lock.json", "TAMPER_DETECTED"); perr != nil {
			fmt.Fprintf(os.Stderr, "delivery-gate: restore apps.lock.json skipped: %v\n", perr)
		} else if _, werr := WriteAppsLock(homeDir, lockDoc); werr != nil {
			fmt.Fprintf(os.Stderr, "delivery-gate: restore apps.lock.json skipped: %v\n", werr)
		}
	} else {
		lockPath := filepath.Join(homeDir, "apps.lock.json")
		_ = withLockfileMutex(homeDir, func() error {
			_ = os.Remove(lockPath)
			return nil
		})
	}
}
