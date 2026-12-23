package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func isPathLink(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0
}

func checkConfigSymlinks(root, code string) (string, error) {
	dgDir := filepath.Join(root, ".delivery-gate")
	cfgPath := filepath.Join(dgDir, "config.json")
	for _, p := range []string{root, dgDir, cfgPath, filepath.Join(dgDir, "config.local.json"), filepath.Join(dgDir, "overrides.json"), filepath.Join(dgDir, ".gitignore")} {
		if isPathLink(p) {
			return "", NewConfigError(code, "symlink: "+p)
		}
	}
	return cfgPath, nil
}

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

func resolveExcludedHomeDir(homeDir string) string {
	if trimmed := strings.TrimSpace(homeDir); trimmed != "" {
		return filepath.Clean(expandUserHome(trimmed))
	}
	if envHome := strings.TrimSpace(os.Getenv("DELIVERY_GATE_HOME")); envHome != "" {
		return filepath.Clean(expandUserHome(envHome))
	}
	if userHome, err := os.UserHomeDir(); err == nil && strings.TrimSpace(userHome) != "" {
		return filepath.Clean(filepath.Join(userHome, ".delivery-gate"))
	}
	return ""
}

func pathCompareKeys(p string) []string {
	c := strings.TrimSpace(p)
	if c == "" {
		return nil
	}
	c = filepath.Clean(expandUserHome(c))
	if abs, err := filepath.Abs(c); err == nil {
		c = abs
	}
	k0 := guardRootKey(c)
	if rr, err := filepath.EvalSymlinks(c); err == nil && rr != "" {
		k1 := guardRootKey(rr)
		if k1 != k0 {
			return []string{k0, k1}
		}
	}
	return []string{k0}
}

func isExcludedHomeDGDir(dgDir, homeDir string) bool {
	effHome := resolveExcludedHomeDir(homeDir)
	if effHome == "" {
		return false
	}
	homeKeys := pathCompareKeys(effHome)
	for _, dk := range pathCompareKeys(dgDir) {
		if slices.Contains(homeKeys, dk) {
			return true
		}
	}
	return false
}

// FindProjectRoot walks upward from start to locate a directory with .delivery-gate/config.json.
func FindProjectRoot(start string) (string, bool) {
	return FindProjectRootExcluding(start, "")
}

// FindProjectRootExcluding walks upward from start to locate a project root while skipping homeDir.
func FindProjectRootExcluding(start, homeDir string) (string, bool) {
	if start == "" {
		return "", false
	}
	dir := filepath.Clean(start)
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		dir = filepath.Dir(dir)
	}
	for {
		dgDir := filepath.Join(dir, ".delivery-gate")
		if !isExcludedHomeDGDir(dgDir, homeDir) {
			if isPathLink(dgDir) {
				return dir, true
			}
			if _, err := os.Stat(filepath.Join(dgDir, "config.json")); err == nil {
				return dir, true
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}

// ReadConfigJSON reads and decodes a JSON object from path.
func ReadConfigJSON(path, code string) (map[string]any, error) {
	if info, err := os.Stat(path); err != nil || info.IsDir() {
		return nil, NewConfigError(code, "missing: "+path)
	}
	rawBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, NewConfigError(code, fmt.Sprintf("bad JSON: %v", err))
	}
	rawBytes = bytes.TrimPrefix(rawBytes, utf8BOM)
	var decoded any
	if err := json.Unmarshal(rawBytes, &decoded); err != nil {
		return nil, NewConfigError(code, fmt.Sprintf("bad JSON: %v", err))
	}
	obj, ok := decoded.(map[string]any)
	if !ok || obj == nil {
		return nil, NewConfigError(code, "must be object")
	}
	return obj, nil
}

func atomicWriteFile(dir, name string, content []byte) (retErr error) {
	fh, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return NewConfigError("CONFIG_ERROR", fmt.Sprintf("create temp file: %v", err))
	}
	tmpPath := fh.Name()
	defer func() {
		if retErr != nil {
			_ = os.Remove(tmpPath)
		}
	}()
	_, writeErr := fh.Write(content)
	syncErr := fh.Sync()
	closeErr := fh.Close()
	if err := firstErr(writeErr, syncErr, closeErr); err != nil {
		return NewConfigError("CONFIG_ERROR", fmt.Sprintf("write temp file: %v", err))
	}
	if err := os.Rename(tmpPath, filepath.Join(dir, name)); err != nil {
		return NewConfigError("CONFIG_ERROR", fmt.Sprintf("rename temp file: %v", err))
	}
	return nil
}

// SaveConfigJSON atomically writes .delivery-gate/.gitignore and .delivery-gate/config.json.
func SaveConfigJSON(root string, data map[string]any) error {
	if _, err := checkConfigSymlinks(root, "CONFIG_ERROR"); err != nil {
		return err
	}
	dgDir := filepath.Join(root, ".delivery-gate")
	if err := os.Mkdir(dgDir, 0o755); err != nil && !os.IsExist(err) {
		return NewConfigError("CONFIG_ERROR", fmt.Sprintf("create config dir: %v", err))
	}
	if _, err := checkConfigSymlinks(root, "CONFIG_ERROR"); err != nil {
		return err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(data); err != nil {
		return NewConfigError("CONFIG_ERROR", fmt.Sprintf("encode config JSON: %v", err))
	}
	return firstErr(
		atomicWriteFile(dgDir, ".gitignore", []byte("*\nconfig.local.json\noverrides.json\n")),
		atomicWriteFile(dgDir, "config.json", buf.Bytes()),
	)
}

// ReadOverridesJSON reads and validates .delivery-gate/overrides.json.
func ReadOverridesJSON(path string) ([]any, bool, error) {
	if _, err := os.Lstat(path); err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, NewConfigError("CONFIG_ERROR", fmt.Sprintf("stat overrides: %v", err))
	}
	if isPathLink(path) {
		return nil, false, NewConfigError("CONFIG_ERROR", "symlink: "+path)
	}
	raw, err := ReadConfigJSON(path, "CONFIG_ERROR")
	if err != nil {
		return nil, false, err
	}
	for k := range raw {
		if k != "overrides" {
			return nil, false, NewConfigError("CONFIG_ERROR", fmt.Sprintf("overrides file contains unknown key %q", k))
		}
	}
	rawOvrs, exists := raw["overrides"]
	if !exists {
		return nil, true, nil
	}
	items, ok := asAnySlice(rawOvrs)
	if !ok {
		return nil, false, NewConfigError("CONFIG_ERROR", "overrides field must be a JSON array")
	}
	return items, true, nil
}

// SaveOverridesJSON atomically writes .delivery-gate/.gitignore and .delivery-gate/overrides.json.
// When overrides is empty, it removes .delivery-gate/overrides.json if present.
func SaveOverridesJSON(root string, overrides []any) error {
	if _, err := checkConfigSymlinks(root, "CONFIG_ERROR"); err != nil {
		return err
	}
	dgDir := filepath.Join(root, ".delivery-gate")
	if len(overrides) == 0 {
		ovrPath := filepath.Join(dgDir, "overrides.json")
		if err := os.Remove(ovrPath); err != nil && !os.IsNotExist(err) {
			return NewConfigError("CONFIG_ERROR", fmt.Sprintf("remove overrides file: %v", err))
		}
		return nil
	}
	if err := os.Mkdir(dgDir, 0o755); err != nil && !os.IsExist(err) {
		return NewConfigError("CONFIG_ERROR", fmt.Sprintf("create config dir: %v", err))
	}
	if _, err := checkConfigSymlinks(root, "CONFIG_ERROR"); err != nil {
		return err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(map[string]any{"overrides": overrides}); err != nil {
		return NewConfigError("CONFIG_ERROR", fmt.Sprintf("encode overrides JSON: %v", err))
	}
	return firstErr(
		atomicWriteFile(dgDir, ".gitignore", []byte("*\nconfig.local.json\noverrides.json\n")),
		atomicWriteFile(dgDir, "overrides.json", buf.Bytes()),
	)
}
