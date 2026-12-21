package server

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/hanzhad/delivery-gate/internal/core"
	"github.com/hanzhad/delivery-gate/internal/runtime"
)

var dotenvKeyRe = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

func (s *Server) handleProjectDotenvPut(r *http.Request, kp runtime.KnownProject) (any, error) {
	body, err := decodeBody(r, true)
	if err != nil {
		return nil, err
	}
	setMap, unsetSet, err := parseDotenvMutationBody(body)
	if err != nil {
		return nil, err
	}
	keys, err := updateProjectDotenv(kp.ProjectRoot, setMap, unsetSet)
	if err != nil {
		return nil, err
	}
	return M{"ok": true, "keys": keys}, nil
}

func parseDotenvMutationBody(body M) (map[string]string, map[string]bool, error) {
	setMap := map[string]string{}
	if rawSet, hasSet := body["set"]; hasSet && rawSet != nil {
		m, ok := rawSet.(map[string]any)
		if !ok {
			return nil, nil, core.NewConfigError("INVALID_ARGS", "set must be an object")
		}
		for k, rawVal := range m {
			if !dotenvKeyRe.MatchString(k) {
				return nil, nil, core.NewConfigError("INVALID_ARGS", fmt.Sprintf("invalid env key: %q", k))
			}
			val, ok := rawVal.(string)
			if !ok {
				return nil, nil, core.NewConfigError("INVALID_ARGS", fmt.Sprintf("value for key %s must be a string", k))
			}
			if strings.ContainsAny(val, "\r\n") {
				return nil, nil, core.NewConfigError("INVALID_ARGS", fmt.Sprintf("value for key %s must not contain newlines", k))
			}
			setMap[k] = val
		}
	}

	unsetSet := map[string]bool{}
	if rawUnset, hasUnset := body["unset"]; hasUnset && rawUnset != nil {
		arr, ok := rawUnset.([]any)
		if !ok {
			return nil, nil, core.NewConfigError("INVALID_ARGS", "unset must be an array of strings")
		}
		for _, item := range arr {
			k, ok := item.(string)
			if !ok || !dotenvKeyRe.MatchString(k) {
				return nil, nil, core.NewConfigError("INVALID_ARGS", fmt.Sprintf("invalid unset key: %v", item))
			}
			unsetSet[k] = true
		}
	}

	return setMap, unsetSet, nil
}

func updateProjectDotenv(projectRoot string, setMap map[string]string, unsetSet map[string]bool) ([]string, error) {
	cleanRoot := filepath.Clean(projectRoot)
	rootInfo, err := os.Lstat(cleanRoot)
	if err != nil {
		return nil, err
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return nil, core.NewConfigError("INVALID_ARGS", "project root symlink is forbidden")
	}

	dgDir := filepath.Join(cleanRoot, ".delivery-gate")
	dgInfo, err := os.Lstat(dgDir)
	if err == nil {
		if dgInfo.Mode()&os.ModeSymlink != 0 || !dgInfo.IsDir() {
			return nil, core.NewConfigError("INVALID_ARGS", "symlinks are forbidden for .delivery-gate")
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if mkErr := os.MkdirAll(dgDir, 0o755); mkErr != nil {
			return nil, mkErr
		}
	} else {
		return nil, err
	}

	envPath := filepath.Join(dgDir, ".env")
	var existingLines []string
	envInfo, err := os.Lstat(envPath)
	if err == nil {
		if envInfo.Mode()&os.ModeSymlink != 0 || !envInfo.Mode().IsRegular() {
			return nil, core.NewConfigError("INVALID_ARGS", "symlinks are forbidden for dotenv file")
		}
		rawBytes, readErr := os.ReadFile(envPath)
		if readErr != nil {
			return nil, readErr
		}
		if len(rawBytes) > 0 {
			text := strings.ReplaceAll(string(rawBytes), "\r\n", "\n")
			text = strings.TrimSuffix(text, "\n")
			existingLines = strings.Split(text, "\n")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	outLines := make([]string, 0, len(existingLines)+len(setMap))
	emitted := map[string]bool{}
	keySet := map[string]bool{}

	for _, line := range existingLines {
		k, isKey := parseDotenvLineKey(line)
		if !isKey {
			outLines = append(outLines, line)
			continue
		}
		if val, ok := setMap[k]; ok {
			if !emitted[k] {
				outLines = append(outLines, k+"="+formatDotenvValue(val))
				emitted[k] = true
				keySet[k] = true
			}
			continue
		}
		if unsetSet[k] {
			continue
		}
		outLines = append(outLines, line)
		keySet[k] = true
	}

	newKeys := make([]string, 0, len(setMap))
	for k := range setMap {
		if !emitted[k] {
			newKeys = append(newKeys, k)
		}
	}
	slices.Sort(newKeys)
	for _, k := range newKeys {
		outLines = append(outLines, k+"="+formatDotenvValue(setMap[k]))
		keySet[k] = true
	}

	var buf strings.Builder
	for _, line := range outLines {
		buf.WriteString(line)
		buf.WriteByte('\n')
	}

	if err := writeFileAtomic0600(dgDir, envPath, []byte(buf.String())); err != nil {
		return nil, err
	}

	sortedKeys := make([]string, 0, len(keySet))
	for k := range keySet {
		sortedKeys = append(sortedKeys, k)
	}
	slices.Sort(sortedKeys)
	return sortedKeys, nil
}

func parseDotenvLineKey(line string) (string, bool) {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") {
		return "", false
	}
	if strings.HasPrefix(s, "export ") {
		s = strings.TrimLeftFunc(s[7:], unicode.IsSpace)
	}
	k, _, ok := strings.Cut(s, "=")
	if !ok {
		return "", false
	}
	k = strings.TrimSpace(k)
	if k == "" {
		return "", false
	}
	return k, true
}

func formatDotenvValue(v string) string {
	if v == "" {
		return ""
	}
	needsQuote := strings.TrimSpace(v) != v || strings.ContainsAny(v, " \t#\"'$\\")
	if !needsQuote {
		return v
	}
	if !strings.ContainsRune(v, '"') && !strings.ContainsRune(v, '\\') {
		return `"` + v + `"`
	}
	if !strings.ContainsRune(v, '\'') {
		return `'` + v + `'`
	}
	escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`).Replace(v)
	return `"` + escaped + `"`
}

func writeFileAtomic0600(dir, targetPath string, data []byte) error {
	tmp, err := os.CreateTemp(dir, ".env.tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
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
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
