package runtime

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hanzhad/delivery-gate/internal/core"
)

// SafeIdentifier validates an app, source, or preset identifier.
func SafeIdentifier(raw string) (string, error) { return trustID(raw, "id", "INVALID_ARGS") }

// SafeRelPath validates a clean relative POSIX path without traversal.
func SafeRelPath(raw string) (string, error) { return trustRel(raw, "path") }

func findCatalogSource(homeDir, name string) (map[string]any, error) {
	if name == "" || name == "official" {
		return nil, nil
	}
	if _, err := SafeIdentifier(name); err != nil {
		return nil, mktFromTrust(err)
	}
	sources, err := LoadSources(homeDir)
	for _, s := range sources {
		if strVal(s["name"]) == name {
			return s, nil
		}
	}
	if err != nil {
		return nil, mktFromTrust(err)
	}
	return nil, mktErr("NOT_FOUND", "unknown source:"+name, nil)
}

// LoadCatalogIndex fetches index.json from official or a named private source.
func LoadCatalogIndex(homeDir, sourceName string, netCfg MarketplaceNet) (map[string]any, error) {
	src, err := findCatalogSource(homeDir, strings.TrimSpace(sourceName))
	if err != nil {
		return nil, err
	}
	return loadSourceIndex(src, netCfg)
}

// ReadCatalogDoc reads a validated relative document from official, a named source, or local apps.
func ReadCatalogDoc(homeDir, sourceName, relPath string, netCfg MarketplaceNet) ([]byte, error) {
	return ReadCatalogDocWithSnapshot(homeDir, sourceName, relPath, netCfg, nil)
}

// ReadCatalogDocWithSnapshot reads a catalog document, resolving local docs from snap revision dirs.
func ReadCatalogDocWithSnapshot(homeDir, sourceName, relPath string, netCfg MarketplaceNet, snap *AppsLockSnapshot) ([]byte, error) {
	rel, err := SafeRelPath(strings.TrimLeft(strings.TrimSpace(relPath), "/"))
	if err != nil {
		return nil, mktFromTrust(err)
	}
	if name := strings.TrimSpace(sourceName); name == "local" {
		if snap == nil {
			snap, _ = ReadAppsLockSnapshot(homeDir)
		}
		var root, tgt string
		if strings.HasPrefix(rel, "presets/") {
			pName, fileRel, ok := strings.Cut(strings.TrimPrefix(rel, "presets/"), "/")
			if !ok {
				return nil, mktErr("INVALID_ARGS", "bad preset doc path:"+rel, nil)
			}
			if _, err := SafeIdentifier(pName); err != nil {
				return nil, mktFromTrust(err)
			}
			if fileRel, err = SafeRelPath(fileRel); err != nil {
				return nil, mktFromTrust(err)
			}
			if ent, has := snapPresetEntry(snap, "local/"+pName); has {
				pRel := strVal(ent["path"])
				pAbs := resolveAbs(filepath.Join(homeDir, filepath.FromSlash(pRel)))
				if strings.HasSuffix(pRel, "/preset.json") {
					root, tgt = filepath.Dir(pAbs), filepath.Join(filepath.Dir(pAbs), filepath.FromSlash(fileRel))
				} else if fileRel == "preset.json" {
					root, tgt = filepath.Dir(pAbs), pAbs
				} else {
					return nil, mktErr("NOT_FOUND", "missing doc:"+rel, nil)
				}
			} else {
				root = resolveAbs(filepath.Join(homeDir, "presets", "local", pName))
				tgt = filepath.Join(root, filepath.FromSlash(fileRel))
			}
		} else {
			aName, fileRel, ok := strings.Cut(strings.TrimPrefix(rel, "apps/"), "/")
			if !ok {
				return nil, mktErr("INVALID_ARGS", "bad app doc path:"+rel, nil)
			}
			if _, err := SafeIdentifier(aName); err != nil {
				return nil, mktFromTrust(err)
			}
			if fileRel, err = SafeRelPath(fileRel); err != nil {
				return nil, mktFromTrust(err)
			}
			if snap != nil {
				if appDir, aErr := snap.AppDir(aName); aErr == nil && appDir != "" {
					root = resolveAbs(appDir)
				}
			}
			if root == "" {
				root = resolveAbs(filepath.Join(homeDir, "apps", aName))
			}
			tgt = filepath.Join(root, filepath.FromSlash(fileRel))
		}
		if core.IsPathLink(tgt) || !strings.HasPrefix(resolveAbs(tgt), root+string(filepath.Separator)) {
			return nil, mktErr("TAMPER_DETECTED", "untrusted path:"+rel, nil)
		}
		if st, err := os.Lstat(tgt); err != nil || !st.Mode().IsRegular() {
			return nil, mktErr("NOT_FOUND", "missing doc:"+rel, err)
		}
		return os.ReadFile(tgt)
	} else if src, err := findCatalogSource(homeDir, name); err != nil {
		return nil, err
	} else {
		return fetchRefBytes(src, rel, netCfg)
	}
}

// CollectCatalogTags returns sorted deduplicated kebab-case tags from index apps.
func CollectCatalogTags(idx map[string]any) []string {
	apps, _ := idx["apps"].(map[string]any)
	seen := map[string]bool{}
	for _, rawApp := range apps {
		am, ok := rawApp.(map[string]any)
		if !ok {
			continue
		}
		for _, tag := range asStrSliceRT(am["tags"]) {
			if core.ValidateKebabTags([]any{tag}, "CONFIG_ERROR") == nil {
				seen[tag] = true
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for tag := range seen {
		out = append(out, tag)
	}
	sort.Strings(out)
	return out
}

func snapPresetEntry(snap *AppsLockSnapshot, key string) (map[string]any, bool) {
	if snap == nil {
		return nil, false
	}
	ent, ok := snap.PresetEntry(key)
	return ent, ok && strVal(ent["path"]) != ""
}
