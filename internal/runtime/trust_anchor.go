package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"strings"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

// OfficialIndexURL is the default public catalog index URL.
const OfficialIndexURL = "https://raw.githubusercontent.com/hanzhad/delivery-gate-apps/main/index.json"

// TrustError reports trust-anchor, source, manifest, lockfile, or archive verification failures.
type TrustError struct {
	Code, Message string
	Err           error
}

func (e *TrustError) Error() string { return e.Message }
func (e *TrustError) Unwrap() error { return e.Err }

var (
	trustIdentRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	trustORRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$`)
	trustSSHRe   = regexp.MustCompile(`^([A-Za-z0-9._-]+)@([A-Za-z0-9.-]+):(.+)$`)
	trustDriveRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])[A-Za-z]:[/\\]`)
	trustHomeRe  = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.-])/(?:home|Users)/[^/\s'"]+`)
	trustTokRes  = []*regexp.Regexp{
		regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36,}`),
		regexp.MustCompile(`github_pat_[A-Za-z0-9_]{22,}`),
		regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{20,}`),
		regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
	}
)

func trustErr(code, msg string, err error) error {
	return &TrustError{Code: code, Message: msg, Err: err}
}

func firstNonEmptyRT(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func trustID(raw any, lbl, code string) (string, error) {
	s, ok := raw.(string)
	if !ok || strings.TrimSpace(s) == "" {
		return "", trustErr(code, "bad "+lbl, nil)
	}
	s = strings.TrimSpace(s)
	if !trustIdentRe.MatchString(s) || s == "." || strings.Contains(s, "..") {
		return "", trustErr(code, fmt.Sprintf("bad %s:%q", lbl, s), nil)
	}
	return s, nil
}

func trustClean(v, lbl string) error {
	if trustHomeRe.MatchString(v) || trustDriveRe.MatchString(v) {
		return trustErr("TRUST_ERROR", "unsafe "+lbl, nil)
	}
	for _, rx := range trustTokRes {
		if rx.MatchString(v) {
			return trustErr("TRUST_ERROR", "unsafe "+lbl, nil)
		}
	}
	return nil
}

func trustNoSym(p string) error {
	c := filepath.Clean(p)
	for {
		if core.IsPathLink(c) {
			return trustErr("TAMPER_DETECTED", "symlink:"+c, nil)
		}
		parent := filepath.Dir(c)
		if parent == c {
			return nil
		}
		c = parent
	}
}

func pathExists(p string) bool { _, err := os.Stat(p); return err == nil }
func strVal(v any) string      { s, _ := v.(string); return s }

func resolveAbs(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		return filepath.Clean(a)
	}
	return filepath.Clean(p)
}

func asIntStrict(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		if float64(int(n)) == n {
			return int(n), true
		}
	}
	return 0, false
}

// SourcesPath returns the path to sources.json under homeDir.
func SourcesPath(homeDir string) string { return filepath.Join(homeDir, "sources.json") }

// AppsLockPath returns the path to apps.lock.json under homeDir.
func AppsLockPath(homeDir string) string { return filepath.Join(homeDir, "apps.lock.json") }

// AppsLockMutexPath returns the path to the lockfile mutex under homeDir.
func AppsLockMutexPath(homeDir string) string { return filepath.Join(homeDir, "apps.lock.lock") }

// AssertTrustedPath verifies that p is outside git checkouts, outside project configs, and not a symlink or group-writable.
func AssertTrustedPath(p, homeDir string, checkParents bool, verifiedAncestors map[string]bool) error {
	if checkParents {
		if err := trustNoSym(p); err != nil {
			return err
		}
	} else if core.IsPathLink(p) {
		return trustErr("TAMPER_DETECTED", "symlink:"+p, nil)
	}
	res, homeRes := resolveAbs(p), ""
	if homeDir != "" {
		homeRes = resolveAbs(homeDir)
	}
	var checked []string
	for anc := res; ; {
		if verifiedAncestors != nil && verifiedAncestors[anc] {
			break
		}
		if gp := filepath.Join(anc, ".git"); pathExists(gp) || core.IsPathLink(gp) {
			return trustErr("TAMPER_DETECTED", "in checkout:"+p, nil)
		}
		dg := filepath.Join(anc, ".delivery-gate")
		if core.IsPathLink(dg) {
			return trustErr("TAMPER_DETECTED", "in project config:"+p, nil)
		}
		if (homeRes == "" || resolveAbs(dg) != homeRes) && pathExists(dg) && (pathExists(filepath.Join(dg, "config.json")) || core.IsPathLink(filepath.Join(dg, "config.json"))) {
			return trustErr("TAMPER_DETECTED", "in project config:"+p, nil)
		}
		checked = append(checked, anc)
		if parent := filepath.Dir(anc); parent == anc {
			break
		} else {
			anc = parent
		}
	}
	if verifiedAncestors != nil {
		for _, a := range checked {
			verifiedAncestors[a] = true
		}
	}
	if st, err := os.Lstat(p); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return trustErr("TAMPER_DETECTED", "symlink:"+p, nil)
		}
		if goruntime.GOOS != "windows" && st.Mode().Perm()&0o022 != 0 {
			return trustErr("TAMPER_DETECTED", "bad mode:"+p, nil)
		}
	}
	return nil
}

// ClearReadonly restores owner write permissions on a non-symlink path.
func ClearReadonly(p string) error {
	st, err := os.Lstat(p)
	if err != nil || core.IsPathLink(p) {
		return nil
	}
	add := os.FileMode(0o600)
	if st.IsDir() {
		add = 0o700
	}
	return os.Chmod(p, st.Mode().Perm()|add)
}

// ClearReadonlyTree recursively restores owner write permissions on a directory tree.
func ClearReadonlyTree(root string) error {
	st, err := os.Lstat(root)
	if err != nil {
		return nil
	}
	_ = ClearReadonly(root)
	if !st.IsDir() || core.IsPathLink(root) {
		return nil
	}
	entries, err := os.ReadDir(root)
	for _, e := range entries {
		_ = ClearReadonlyTree(filepath.Join(root, e.Name()))
	}
	return err
}

// SetReadonly removes write permissions on a non-symlink file or directory.
func SetReadonly(p string, executable bool) error {
	st, err := os.Lstat(p)
	if err != nil || core.IsPathLink(p) {
		return nil
	}
	mode := os.FileMode(0o444)
	if st.IsDir() || executable {
		mode = 0o555
	}
	return os.Chmod(p, mode)
}

func writeFileAtomicWithRetry(dst string, raw []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".tmp-*")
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
	if goruntime.GOOS != "windows" {
		_ = tmp.Chmod(0o600)
	}
	if _, err := tmp.Write(raw); err != nil {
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
	_ = os.Chmod(tmpPath, mode)
	var rErr error
	for i := 0; i < 10; i++ {
		rErr = os.Rename(tmpPath, dst)
		if rErr == nil || !isFileLockError(rErr) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if rErr != nil {
		return rErr
	}
	cleanup = false
	_ = os.Chmod(dst, mode)
	return nil
}

func atomicWriteJSON(dst string, data any, mode os.FileMode) (string, error) {
	if err := trustNoSym(dst); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return "", err
	}
	_ = ClearReadonly(dst)
	raw, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return "", err
	}
	raw = append(raw, '\n')
	if err := writeFileAtomicWithRetry(dst, raw, mode); err != nil {
		return "", err
	}
	return dst, nil
}

// SHA256File computes the lowercase hex SHA-256 digest of a regular non-symlink file.
func SHA256File(p string) (string, error) {
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() || core.IsPathLink(p) {
		return "", trustErr("TAMPER_DETECTED", "missing file:"+p, err)
	}
	fh, err := os.Open(p)
	if err != nil {
		return "", trustErr("TAMPER_DETECTED", "missing file:"+p, err)
	}
	defer fh.Close()
	h := sha256.New()
	if _, err := io.Copy(h, fh); err != nil {
		return "", trustErr("TAMPER_DETECTED", "read file:"+p, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ResolveOfficialIndexURL resolves the official catalog index URL with optional environment override.
func ResolveOfficialIndexURL(officialIndexURL string, env map[string]string) (string, error) {
	envVal := strings.TrimSpace(os.Getenv("DELIVERY_GATE_INDEX_URL"))
	if env != nil {
		envVal = strings.TrimSpace(env["DELIVERY_GATE_INDEX_URL"])
	}
	raw := firstNonEmptyRT(strings.TrimSpace(officialIndexURL), envVal)
	if raw == "" {
		return OfficialIndexURL, nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", trustErr("TRUST_ERROR", fmt.Sprintf("bad index URL:%q", raw), err)
	}
	return raw, nil
}

// VerifyHomeEnv validates that an optional global .env under homeDir is a trusted regular 0600 file.
func VerifyHomeEnv(homeDir string) error {
	envPath := filepath.Join(homeDir, ".env")
	st, err := os.Lstat(envPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return trustErr("CONFIG_ERROR", "stat global .env:"+envPath, err)
	}
	if st.Mode()&os.ModeSymlink != 0 || core.IsPathLink(envPath) {
		return trustErr("TAMPER_DETECTED", "symlink global .env:"+envPath, nil)
	}
	if !st.Mode().IsRegular() {
		return trustErr("CONFIG_ERROR", "global .env must be a regular file:"+envPath, nil)
	}
	if goruntime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return trustErr("CONFIG_ERROR", "global .env must have mode 0600:"+envPath, nil)
	}
	return AssertTrustedPath(envPath, homeDir, true, nil)
}

// RecoveryHintForApp returns an actionable CLI recovery hint for an app error.
func RecoveryHintForApp(appName, source string) string {
	an := strings.TrimSpace(appName)
	if an == "" {
		return "Run 'delivery-gate setup'."
	}
	if source == "local" {
		return fmt.Sprintf("Run 'delivery-gate app register <source_dir> --name %s --confirm-owner'.", an)
	}
	return fmt.Sprintf("Run 'delivery-gate app update %s' (or 'delivery-gate setup').", an)
}

// RecoveryHintForPreset returns an actionable CLI recovery hint for a preset error.
func RecoveryHintForPreset(provider, name string) string {
	pr, pn := strings.TrimSpace(provider), strings.TrimSpace(name)
	if pr == "" || pn == "" {
		return "Run 'delivery-gate setup'."
	}
	if pr == "local" {
		return fmt.Sprintf("Run 'delivery-gate preset import <file> --name %s' (or 'delivery-gate setup').", pn)
	}
	return fmt.Sprintf("Run 'delivery-gate preset update %s/%s' (or 'delivery-gate setup').", pr, pn)
}
