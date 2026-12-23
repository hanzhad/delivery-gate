// Package install manages opt-in shell harness installation, profiles, PATH, and rollback.
package install
import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"slices"
	"strings"
	"github.com/hanzhad/delivery-gate/internal/shellharness/argv"
)
const (
	StateInstalled, StateNotInstalled, StatePartialRollback = "installed", "not_installed", "partial_rollback"
	MarkerBegin, MarkerEnd                                  = "# >>> delivery-gate shell-harness >>>", "# <<< delivery-gate shell-harness <<<"
	ErrOwnerConfirmationRequired, ErrProfileMarkerCorrupt   = "OWNER_CONFIRMATION_REQUIRED", "PROFILE_MARKER_CORRUPT"
	ErrShimInUse, ErrRollbackPartial                        = "SHIM_IN_USE", "ROLLBACK_PARTIAL"
	ErrElevationRequired                                    = "ELEVATION_REQUIRED"
	elevatedRemediationMsg                                  = "elevated privileges required for --elevated-path; re-run from an elevated Administrator prompt (or omit --elevated-path for user-scope HKCU PATH)"
	WarnShimsStale, WarnShadowedBySystemPath, noEOLMarker   = "SHIMS_STALE", "SHADOWED_BY_SYSTEM_PATH", "# dg-no-trailing-eol"
)
var (
	utf8BOM         = []byte{0xEF, 0xBB, 0xBF}
	interceptToolRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
)
type (
	Error struct {
		Code, Message string
		Err           error
	}
	PathStore interface {
		Read(scope string) (string, string, error)
		Write(scope, value, valueType string) error
	}
	FaultInjector struct {
		FailStep, FailRemoveShim, FailRemoveScope string
		ReplaceFn                                 func(oldPath, newPath string) error
	}
	InstallOptions   struct{ ConfirmOwner, SystemPath, ElevatedPath, NoProfile, NoUserPath bool }
	UninstallOptions struct{ ElevatedPath bool }
	PathBackup     struct{ Value, ValueType string }
	Manifest       struct {
		State, BinaryPath, ShimsDir        string
		Shims, Profiles, GitBashProfiles   []string
		WindowsUserPath, WindowsSystemPath *PathBackup
		Stale, Shadowed                    bool
		Warnings                           []string
	}
	StatusResult struct {
		State, ShimsDir string
		Shims, Warnings []string
		Stale, Shadowed bool
	}
	RefreshResult struct{ Updated, Stale, Warnings []string }
	Manager       struct {
		HomeDir, UserHome, BinaryPath, GOOS string
		ProfileTargets, GitBashProfiles     []string
		PathStore                           PathStore
		ExtraTools                          []string
		IsElevated                          func() bool
		SystemPathEntries                   func() []string
		Faults                              *FaultInjector
	}
)
func (e *Error) Error() string { if e.Err != nil { return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.Err) }; return fmt.Sprintf("%s: %s", e.Code, e.Message) }
func (e *Error) Unwrap() error { return e.Err }
func ToMSYSPath(p string) string {
	s := strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	if len(s) >= 2 && s[1] == ':' && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) {
		return "/" + strings.ToLower(s[:1]) + s[2:]
	}
	return s
}
func (m *Manager) isWin() bool { return m.GOOS == "windows" || (m.GOOS == "" && goruntime.GOOS == "windows") }
func (m *Manager) isElevated() bool { if m.IsElevated != nil { return m.IsElevated() }; return defaultIsElevated() }
func elevationError(cause error) error { return &Error{Code: ErrElevationRequired, Message: elevatedRemediationMsg, Err: cause} }
func isPermissionErr(err error) bool {
	if err == nil { return false }
	if os.IsPermission(err) { return true }
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "access is denied") || strings.Contains(msg, "permission denied")
}
func (m *Manager) managedTools() ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, t := range argv.ManagedTools() {
		key := strings.ToLower(t)
		if !seen[key] { seen[key] = true; out = append(out, t) }
	}
	for _, raw := range m.ExtraTools {
		if raw == "" || raw == "." || raw == ".." || !interceptToolRe.MatchString(raw) {
			return nil, &Error{Code: "INVALID_TOOL_NAME", Message: fmt.Sprintf("invalid harness intercept tool name %q", raw)}
		}
		key := strings.ToLower(raw)
		if !seen[key] { seen[key] = true; out = append(out, key) }
	}
	slices.Sort(out)
	return out, nil
}
func (m *Manager) shimPath(dir, tool string) string { if m.isWin() { return filepath.Join(dir, tool+".exe") }; return filepath.Join(dir, tool) }
func addWarn(l []string, v string) []string { if slices.Contains(l, v) { return l }; return append(l, v) }
func (m *Manager) loadMF() (Manifest, bool, error) { raw, err := os.ReadFile(filepath.Join(m.HomeDir, "shell-harness.json")); if os.IsNotExist(err) { return Manifest{}, false, nil }; var mf Manifest; if err != nil { return mf, false, err }; return mf, true, json.Unmarshal(raw, &mf) }
func (m *Manager) saveMF(mf Manifest) error { _ = os.MkdirAll(m.HomeDir, 0o700); b, err := json.MarshalIndent(mf, "", "  "); if err != nil { return err }; p := filepath.Join(m.HomeDir, "shell-harness.json"); if err = os.WriteFile(p+".tmp", b, 0o600); err == nil { if err = os.Rename(p+".tmp", p); err == nil { return os.Chmod(p, 0o600) }; _ = os.Remove(p+".tmp") }; return err }
func (m *Manager) chmodShim(p string) {
	if !m.isWin() {
		return
	}
	if fi, err := os.Lstat(p); err == nil && fi.Mode()&os.ModeSymlink == 0 {
		_ = os.Chmod(p, 0o600)
	}
}
func (m *Manager) createShim(target, bin string) error {
	m.chmodShim(target)
	_ = os.Remove(target)
	if !m.isWin() {
		if os.Symlink(bin, target) == nil {
			return nil
		}
		return os.WriteFile(target, []byte(fmt.Sprintf("#!/bin/sh\nexec %q \"$@\"\n", bin)), 0o555)
	}
	if os.Link(bin, target) == nil {
		return nil
	}
	b, err := os.ReadFile(bin)
	if err != nil {
		return err
	}
	return os.WriteFile(target, b, 0o755)
}
func (m *Manager) removeShim(dir, tool string) error { if m.Faults != nil && m.Faults.FailRemoveShim == tool { return fmt.Errorf("cannot remove shim %s", tool) }; sp := m.shimPath(dir, tool); m.chmodShim(sp); if err := os.Remove(sp); err != nil && !os.IsNotExist(err) { return err }; return nil }
func (m *Manager) restoreScope(scope string, bk *PathBackup) error { if m.PathStore == nil || bk == nil { return nil }; if m.Faults != nil && m.Faults.FailRemoveScope == scope { return fmt.Errorf("cannot restore %s PATH", scope) }; return m.PathStore.Write(scope, bk.Value, bk.ValueType) }
func (m *Manager) probeShadowed() bool {
	if !m.isWin() || m.SystemPathEntries == nil {
		return false
	}
	tools, err := m.managedTools()
	if err != nil { tools = argv.ManagedTools() }
	for _, d := range m.SystemPathEntries() {
		for _, tool := range tools {
			if _, err := os.Stat(filepath.Join(d, tool+".exe")); err == nil {
				return true
			}
		}
	}
	return false
}
func resolveProfile(path, home string) (string, error) {
	if st, err := os.Lstat(path); err != nil || st.Mode()&os.ModeSymlink == 0 {
		return path, nil
	}
	res, err := filepath.EvalSymlinks(path)
	if err == nil && home != "" {
		ah, _ := filepath.Abs(home)
		if rh, e := filepath.EvalSymlinks(ah); e == nil {
			ah = rh
		}
		if at, e := filepath.Abs(res); e == nil {
			if rel, re := filepath.Rel(ah, at); re != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
				return "", &Error{Code: ErrProfileMarkerCorrupt, Message: "symlink escapes home: " + path}
			}
		}
	}
	return res, err
}
func findMarkers(body []byte) (int, int, bool, error) {
	b, e := bytes.Index(body, []byte(MarkerBegin)), bytes.Index(body, []byte(MarkerEnd))
	if b < 0 && e < 0 {
		return 0, 0, false, nil
	}
	if b < 0 || e < 0 || e < b || bytes.Count(body, []byte(MarkerBegin)) != 1 || bytes.Count(body, []byte(MarkerEnd)) != 1 {
		return 0, 0, false, &Error{Code: ErrProfileMarkerCorrupt, Message: "corrupt harness marker"}
	}
	end := e + len(MarkerEnd)
	if bytes.HasPrefix(body[end:], []byte("\r\n")) {
		end += 2
	} else if end < len(body) && body[end] == '\n' {
		end++
	}
	return b, end, true, nil
}
func writeProf(path string, data []byte) error { perm := os.FileMode(0o600); if st, err := os.Stat(path); err == nil { perm = st.Mode().Perm() }; return os.WriteFile(path, data, perm) }
func editProfile(path, home, shimsDir string, remove bool) ([]byte, bool, error) {
	t, err := resolveProfile(path, home)
	if err != nil {
		return nil, false, err
	}
	raw, err := os.ReadFile(t)
	ex := err == nil
	if (err != nil && !os.IsNotExist(err)) || (remove && !ex) {
		return nil, ex, err
	}
	hasBOM, body := bytes.HasPrefix(raw, utf8BOM), bytes.TrimPrefix(raw, utf8BOM)
	s, e, found, err := findMarkers(body)
	if err != nil || (remove && !found) {
		return raw, ex, err
	}
	eol := "\n"
	if bytes.Contains(body, []byte("\r\n")) {
		eol = "\r\n"
	}
	var out bytes.Buffer
	if hasBOM {
		out.Write(utf8BOM)
	}
	if found {
		if remove && bytes.Contains(body[s:e], []byte(noEOLMarker)) {
			if s >= 2 && body[s-2] == '\r' && body[s-1] == '\n' {
				s -= 2
			} else if s >= 1 && body[s-1] == '\n' {
				s--
			}
		}
		out.Write(body[:s])
	} else {
		out.Write(body)
	}
	if !remove {
		flag := ""
		if (found && bytes.Contains(body[s:e], []byte(noEOLMarker))) || (!found && len(body) > 0 && !bytes.HasSuffix(body, []byte("\n"))) {
			if !found {
				out.WriteString(eol)
			}
			flag = noEOLMarker + eol
		}
		fmt.Fprintf(&out, "%s%s%sexport PATH=%q:\"$PATH\"%s%s%s", MarkerBegin, eol, flag, shimsDir, eol, MarkerEnd, eol)
	}
	if found {
		out.Write(body[e:])
	}
	_ = os.MkdirAll(filepath.Dir(t), 0o700)
	return raw, ex, writeProf(t, out.Bytes())
}
func (m *Manager) Install(opts InstallOptions) (Manifest, error) {
	if !opts.ConfirmOwner {
		return Manifest{}, &Error{Code: ErrOwnerConfirmationRequired, Message: "pass --confirm-owner"}
	}
	if opts.ElevatedPath && !m.isElevated() {
		return Manifest{}, elevationError(nil)
	}
	tools, err := m.managedTools()
	if err != nil {
		return Manifest{}, err
	}
	shimsDir, mfPath := filepath.Join(m.HomeDir, "shims"), filepath.Join(m.HomeDir, "shell-harness.json")
	prev, _, _ := m.loadMF()
	mf := Manifest{State: StateInstalled, BinaryPath: m.BinaryPath, ShimsDir: shimsDir}
	if !opts.NoProfile {
		targets := m.ProfileTargets
		if m.isWin() {
			targets = append(slices.Clone(targets), m.GitBashProfiles...)
		}
		for _, p := range targets {
			t, err := resolveProfile(p, m.UserHome)
			if err != nil {
				return Manifest{}, err
			}
			if raw, re := os.ReadFile(t); re == nil {
				if _, _, _, err = findMarkers(bytes.TrimPrefix(raw, utf8BOM)); err != nil {
					return Manifest{}, err
				}
			}
		}
	}
	var rbs []func() error
	rb := func(cause error) (Manifest, error) {
		var errs []string
		for i := len(rbs) - 1; i >= 0; i-- {
			if e := rbs[i](); e != nil {
				errs = append(errs, e.Error())
			}
		}
		if len(errs) > 0 {
			mf.State, mf.Warnings = StatePartialRollback, append(mf.Warnings, errs...)
			_ = m.saveMF(mf)
			return mf, &Error{Code: ErrRollbackPartial, Message: strings.Join(errs, "; "), Err: cause}
		}
		_ = os.Remove(mfPath)
		return Manifest{}, cause
	}
	fail := func(step string) error { if m.Faults != nil && m.Faults.FailStep == step { return fmt.Errorf("injected failure: %s", step) }; return nil }
	if err := os.MkdirAll(shimsDir, 0o700); err != nil {
		return Manifest{}, err
	}
	if err := fail("shims"); err != nil {
		return rb(err)
	}
	for _, tool := range tools {
		if err := m.createShim(m.shimPath(shimsDir, tool), m.BinaryPath); err != nil {
			return rb(err)
		}
		t := tool
		mf.Shims, rbs = append(mf.Shims, t), append(rbs, func() error { return m.removeShim(shimsDir, t) })
	}
	if !opts.NoProfile {
		if err := fail("profile"); err != nil {
			return rb(err)
		}
		for _, grp := range []struct {
			ps  []string
			dir string
			dst *[]string
		}{{m.ProfileTargets, shimsDir, &mf.Profiles}, {m.GitBashProfiles, ToMSYSPath(shimsDir), &mf.GitBashProfiles}} {
			if grp.dst == &mf.GitBashProfiles && !m.isWin() {
				continue
			}
			for _, p := range grp.ps {
				orig, ex, err := editProfile(p, m.UserHome, grp.dir, false)
				if err != nil {
					return rb(err)
				}
				*grp.dst, err = append(*grp.dst, p), nil
				pc := p
				rbs = append(rbs, func() error {
					t, e := resolveProfile(pc, m.UserHome)
					if e != nil || !ex {
						if e == nil {
							if e = os.Remove(t); os.IsNotExist(e) {
								return nil
							}
						}
						return e
					}
					return writeProf(t, orig)
				})
			}
		}
	}
	for _, sc := range []struct {
		n  string
		on bool
		d  **PathBackup
	}{{"hkcu", !opts.NoUserPath, &mf.WindowsUserPath}, {"hklm", opts.SystemPath || opts.ElevatedPath, &mf.WindowsSystemPath}} {
		if !m.isWin() || m.PathStore == nil || !sc.on {
			continue
		}
		if err := fail(sc.n); err != nil {
			return rb(err)
		}
		cur, typ, err := m.PathStore.Read(sc.n)
		if err != nil {
			return rb(err)
		}
		if typ == "" {
			typ = "REG_EXPAND_SZ"
		}
		norm, parts := strings.ToLower(strings.TrimRight(shimsDir, `\/`)), []string{shimsDir}
		for _, p := range strings.Split(cur, ";") {
			if t := strings.TrimSpace(p); t != "" && strings.ToLower(strings.TrimRight(t, `\/`)) != norm {
				parts = append(parts, t)
			}
		}
		bk, n := &PathBackup{Value: cur, ValueType: typ}, sc.n
		if n == "hkcu" && prev.WindowsUserPath != nil {
			bk = prev.WindowsUserPath
		} else if n == "hklm" && prev.WindowsSystemPath != nil {
			bk = prev.WindowsSystemPath
		}
		if err = m.PathStore.Write(n, strings.Join(parts, ";"), typ); err != nil {
			if n == "hklm" && isPermissionErr(err) {
				return rb(elevationError(err))
			}
			return rb(err)
		}
		*sc.d, rbs = bk, append(rbs, func() error { return m.restoreScope(n, bk) })
	}
	if m.probeShadowed() && !(opts.SystemPath || opts.ElevatedPath) {
		mf.Shadowed, mf.Warnings = true, addWarn(mf.Warnings, WarnShadowedBySystemPath)
	}
	if err := fail("manifest"); err != nil {
		return rb(err)
	}
	if err := m.saveMF(mf); err != nil {
		return rb(err)
	}
	return mf, nil
}
func (m *Manager) Uninstall() error { return m.UninstallWithOptions(UninstallOptions{}) }
func (m *Manager) UninstallWithOptions(opts UninstallOptions) error {
	if opts.ElevatedPath && !m.isElevated() {
		return elevationError(nil)
	}
	mf, ok, err := m.loadMF()
	if err != nil || !ok {
		return err
	}
	var errs []string
	rec := func(e error) {
		if e != nil {
			errs = append(errs, e.Error())
		}
	}
	rec(m.restoreScope("hklm", mf.WindowsSystemPath))
	rec(m.restoreScope("hkcu", mf.WindowsUserPath))
	for _, p := range append(slices.Clone(mf.Profiles), mf.GitBashProfiles...) {
		_, _, e := editProfile(p, m.UserHome, "", true)
		rec(e)
	}
	for _, tool := range mf.Shims {
		rec(m.removeShim(mf.ShimsDir, tool))
	}
	_ = os.Remove(mf.ShimsDir)
	if len(errs) > 0 {
		mf.State, mf.Warnings = StatePartialRollback, append(mf.Warnings, errs...)
		_ = m.saveMF(mf)
		return &Error{Code: ErrRollbackPartial, Message: strings.Join(errs, "; ")}
	}
	if err = os.Remove(filepath.Join(m.HomeDir, "shell-harness.json")); os.IsNotExist(err) {
		return nil
	}
	return err
}
func (m *Manager) Status() (StatusResult, error) {
	mf, ok, err := m.loadMF()
	if err != nil || !ok {
		return StatusResult{State: StateNotInstalled}, err
	}
	w, sh := slices.Clone(mf.Warnings), mf.Shadowed
	if m.probeShadowed() && mf.WindowsSystemPath == nil {
		sh, w = true, addWarn(w, WarnShadowedBySystemPath)
	}
	if mf.Stale {
		w = addWarn(w, WarnShimsStale)
	}
	return StatusResult{State: mf.State, ShimsDir: mf.ShimsDir, Shims: mf.Shims, Stale: mf.Stale, Shadowed: sh, Warnings: w}, nil
}
func (m *Manager) RefreshShims() (RefreshResult, error) {
	mf, ok, err := m.loadMF()
	if err != nil || !ok {
		return RefreshResult{}, err
	}
	rep := os.Rename
	if m.Faults != nil && m.Faults.ReplaceFn != nil {
		rep = m.Faults.ReplaceFn
	}
	tools, err := m.managedTools()
	if err != nil {
		return RefreshResult{}, err
	}
	var res RefreshResult
	for _, tool := range tools {
		dst := m.shimPath(mf.ShimsDir, tool)
		tmp, old := dst+".tmp", dst+".old"
		m.chmodShim(dst)
		if err = m.createShim(tmp, m.BinaryPath); err != nil {
			res.Stale, res.Warnings = append(res.Stale, tool), append(res.Warnings, fmt.Sprintf("%s: %s: %v", ErrShimInUse, tool, err))
			continue
		}
		if err = rep(tmp, dst); err != nil {
			m.chmodShim(old)
			_ = os.Remove(old)
			if rep(dst, old) == nil {
				if rep(tmp, dst) == nil {
					res.Updated = append(res.Updated, tool)
					continue
				}
				if rerr := rep(old, dst); rerr != nil {
					w := fmt.Sprintf("SHIM_RESTORE_FAILED:%s: %v", tool, rerr)
					res.Warnings, mf.Warnings = addWarn(res.Warnings, w), addWarn(mf.Warnings, w)
				}
			}
			_ = os.Remove(tmp)
			res.Stale, res.Warnings = append(res.Stale, tool), append(res.Warnings, fmt.Sprintf("%s: %s: %v", ErrShimInUse, tool, err))
			continue
		}
		res.Updated = append(res.Updated, tool)
	}
	kept := slices.Clone(tools)
	for _, prev := range mf.Shims {
		if slices.Contains(tools, prev) {
			continue
		}
		if rerr := m.removeShim(mf.ShimsDir, prev); rerr != nil {
			kept = append(kept, prev)
			res.Stale = append(res.Stale, prev)
			res.Warnings = addWarn(res.Warnings, fmt.Sprintf("%s: %s: %v", ErrShimInUse, prev, rerr))
		}
	}
	slices.Sort(kept)
	mf.Shims = kept
	if mf.Stale = len(res.Stale) > 0; mf.Stale {
		mf.Warnings = addWarn(mf.Warnings, WarnShimsStale)
	} else {
		mf.Warnings = slices.DeleteFunc(mf.Warnings, func(w string) bool { return w == WarnShimsStale })
	}
	_ = m.saveMF(mf)
	return res, nil
}