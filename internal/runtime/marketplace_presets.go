package runtime

import (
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

// InstalledPresetInfo summarizes a locked preset entry from apps.lock.json.
type InstalledPresetInfo struct {
	Ref, Version, Source, Path, SHA256, InstalledAt string
}

// UpdatePresetsOptions configures UpdatePresets behavior.
type UpdatePresetsOptions struct {
	Ref, SourceName string
	Net             MarketplaceNet
}

func validatePresetData(data map[string]any) error {
	if data == nil {
		return mktErr("CONFIG_ERROR", "invalid preset keys", nil)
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
	if err := core.ValidateUntrustedFields(data, "CONFIG_ERROR", nil); err != nil {
		return mktErr("CONFIG_ERROR", err.Error(), err)
	}
	return nil
}

func writeBytesAtomicReadonly(dst string, data []byte) error {
	if err := trustNoSym(dst); err != nil {
		return mktFromTrust(err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	_ = ClearReadonly(dst)
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".t-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = ClearReadonly(tmpPath)
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = SetReadonly(tmpPath, false)
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	_ = SetReadonly(dst, false)
	return nil
}

func installPresetFromMeta(homeDir, prov, pn string, meta, src map[string]any, netCfg MarketplaceNet) (InstalledPresetInfo, error) {
	pURL := firstNonEmptyRT(strVal(meta["url"]), "presets/"+pn+".json")
	raw, err := fetchRefBytes(src, pURL, netCfg)
	if err != nil {
		return InstalledPresetInfo{}, err
	}
	sh, err := verifyDataSHA256(raw, meta["sha256"], prov+"/"+pn)
	if err != nil {
		return InstalledPresetInfo{}, err
	}
	parsed, err := parseJSONObject(raw, "preset", "TAMPER_DETECTED")
	if err != nil {
		return InstalledPresetInfo{}, err
	}
	if err := validatePresetData(parsed); err != nil {
		return InstalledPresetInfo{}, err
	}
	rel := fmt.Sprintf("presets/%s/%s.json", prov, pn)
	if err := writeBytesAtomicReadonly(filepath.Join(homeDir, filepath.FromSlash(rel)), raw); err != nil {
		return InstalledPresetInfo{}, err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	ver := strVal(meta["version"])
	ref := prov + "/" + pn
	ent := map[string]any{
		"version": ver, "source": prov, "path": rel, "sha256": sh, "installed_at": now,
	}
	if _, err := UpdateAppsLock(homeDir, func(d map[string]any) error {
		d["presets"].(map[string]any)[ref] = ent
		return nil
	}); err != nil {
		return InstalledPresetInfo{}, mktFromTrust(err)
	}
	return InstalledPresetInfo{Ref: ref, Version: ver, Source: prov, Path: rel, SHA256: sh, InstalledAt: now}, nil
}

// ImportLocalPreset validates and imports a local preset JSON file into homeDir under local/<name>.
func ImportLocalPreset(homeDir, srcPath, name string) (InstalledPresetInfo, error) {
	if core.IsPathLink(srcPath) {
		return InstalledPresetInfo{}, mktErr("NOT_FOUND", "missing:"+srcPath, nil)
	}
	st, err := os.Stat(srcPath)
	if err != nil || !st.Mode().IsRegular() {
		return InstalledPresetInfo{}, mktErr("NOT_FOUND", "missing:"+srcPath, err)
	}
	rawBytes, err := os.ReadFile(srcPath)
	if err != nil {
		return InstalledPresetInfo{}, mktErr("CONFIG_ERROR", fmt.Sprintf("bad JSON:%v", err), err)
	}
	data, err := parseJSONObject(rawBytes, "JSON", "CONFIG_ERROR")
	if err != nil {
		return InstalledPresetInfo{}, err
	}
	if err := validatePresetData(data); err != nil {
		return InstalledPresetInfo{}, err
	}
	stem := strings.TrimSuffix(filepath.Base(srcPath), filepath.Ext(srcPath))
	pn, err := trustID(firstNonEmptyRT(strings.TrimSpace(name), stem), "preset", "CONFIG_ERROR")
	if err != nil {
		return InstalledPresetInfo{}, mktFromTrust(err)
	}
	rel := fmt.Sprintf("presets/local/%s.json", pn)
	dest, err := atomicWriteJSON(filepath.Join(homeDir, filepath.FromSlash(rel)), data, 0o444)
	if err != nil {
		return InstalledPresetInfo{}, mktFromTrust(err)
	}
	sh, err := SHA256File(dest)
	if err != nil {
		return InstalledPresetInfo{}, mktFromTrust(err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	ref := "local/" + pn
	ent := map[string]any{
		"version": "local", "source": "local", "path": rel, "sha256": sh, "installed_at": now,
	}
	if _, err := UpdateAppsLock(homeDir, func(d map[string]any) error {
		d["presets"].(map[string]any)[ref] = ent
		return nil
	}); err != nil {
		return InstalledPresetInfo{}, mktFromTrust(err)
	}
	return InstalledPresetInfo{Ref: ref, Version: "local", Source: "local", Path: rel, SHA256: sh, InstalledAt: now}, nil
}

// UpdatePresets fetches, verifies, and updates remote presets from official or configured sources.
func UpdatePresets(homeDir string, opts UpdatePresetsOptions) ([]InstalledPresetInfo, error) {
	lock, err := ReadAppsLock(homeDir)
	if err != nil {
		return nil, mktFromTrust(err)
	}
	sources, err := LoadSources(homeDir)
	if err != nil {
		return nil, mktFromTrust(err)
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
			return nil, mktErr("CONFIG_ERROR", "local presets must be updated via 'delivery-gate preset import'", nil)
		}
		if sn != "official" && sm[sn] == nil {
			return nil, mktErr("NOT_FOUND", "unknown source:"+opts.SourceName, nil)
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
				return nil, mktFromTrust(err)
			}
			if pn, err = trustID(parts[1], "preset", "CONFIG_ERROR"); err != nil {
				return nil, mktFromTrust(err)
			}
			if sn != "" && prov != sn {
				return nil, mktErr("CONFIG_ERROR", fmt.Sprintf("source mismatch:%s != %s", prov, sn), nil)
			}
		} else {
			if pn, err = trustID(ref, "preset", "CONFIG_ERROR"); err != nil {
				return nil, mktFromTrust(err)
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
					return nil, mktErr("CONFIG_ERROR", fmt.Sprintf("ambiguous preset '%s' across sources: %s; pass --source", pn, strings.Join(matches, ", ")), nil)
				}
				if len(matches) == 1 {
					prov = matches[0]
				} else {
					prov = "official"
				}
			}
		}
		if prov == "local" {
			return nil, mktErr("CONFIG_ERROR", fmt.Sprintf("local preset '%s/%s' must be updated via 'delivery-gate preset import'", prov, pn), nil)
		}
		if !connected[prov] {
			return nil, mktErr("NOT_FOUND", "unknown source:"+prov, nil)
		}
		targets = append(targets, target{prov: prov, pn: pn})
	}

	idxCache := map[string]map[string]any{}
	type plan struct {
		prov, pn string
		pm, src  map[string]any
	}
	var plans []plan
	for _, t := range targets {
		var srcObj map[string]any
		if t.prov != "official" {
			srcObj = sm[t.prov]
		}
		idx, ok := idxCache[t.prov]
		if !ok {
			if idx, err = loadSourceIndex(srcObj, opts.Net); err != nil {
				return nil, err
			}
			idxCache[t.prov] = idx
		}
		pMap, _ := idx["presets"].(map[string]any)
		pm, ok := pMap[t.pn].(map[string]any)
		if !ok {
			return nil, mktErr("NOT_FOUND", fmt.Sprintf("unknown preset:%s/%s", t.prov, t.pn), nil)
		}
		plans = append(plans, plan{prov: t.prov, pn: t.pn, pm: maps.Clone(pm), src: srcObj})
	}
	updated := make([]InstalledPresetInfo, 0, len(plans))
	for _, pl := range plans {
		ent, err := installPresetFromMeta(homeDir, pl.prov, pl.pn, pl.pm, pl.src, opts.Net)
		if err != nil {
			return nil, err
		}
		updated = append(updated, ent)
	}
	return updated, nil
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
		out = append(out, InstalledPresetInfo{
			Ref: ref, Version: strVal(m["version"]), Source: strVal(m["source"]),
			Path: strVal(m["path"]), SHA256: strVal(m["sha256"]), InstalledAt: strVal(m["installed_at"]),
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

// ExportPreset verifies an installed preset and writes its contents to outputPath.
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
	if err := os.MkdirAll(filepath.Dir(outputPath), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(outputPath, raw, 0o600); err != nil {
		return "", err
	}
	return outputPath, nil
}

// RemovePreset deletes an installed preset file and removes its entry from apps.lock.json.
func RemovePreset(homeDir, ref string) (string, error) {
	rawProv, rawPN := splitPresetRef(strings.TrimSpace(ref))
	key, p, err := ResolvePresetPath(homeDir, rawProv, rawPN, nil)
	if err != nil {
		return "", mktFromTrust(err)
	}
	if core.IsPathLink(p) {
		_ = os.Remove(p)
	} else if pathExists(p) {
		_ = ClearReadonly(p)
		if err := os.Remove(p); err != nil {
			return "", err
		}
	}
	if _, err := UpdateAppsLock(homeDir, func(d map[string]any) error {
		delete(d["presets"].(map[string]any), key)
		return nil
	}); err != nil {
		return "", mktFromTrust(err)
	}
	return key, nil
}
