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
	rel, err := SafeRelPath(strings.TrimLeft(strings.TrimSpace(relPath), "/"))
	if err != nil {
		return nil, mktFromTrust(err)
	}
	if name := strings.TrimSpace(sourceName); name == "local" {
		base, sub := filepath.Join(homeDir, "apps"), rel
		if strings.HasPrefix(rel, "presets/") {
			base, sub = filepath.Join(homeDir, "presets", "local"), strings.TrimPrefix(rel, "presets/")
		} else {
			sub = strings.TrimPrefix(rel, "apps/")
		}
		root := resolveAbs(base)
		tgt := filepath.Join(root, filepath.FromSlash(sub))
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
