package runtime

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

// MarketplaceError reports marketplace fetch, install, registration, or removal failures.
type MarketplaceError struct {
	Code, Message string
	Err           error
}

func (e *MarketplaceError) Error() string { return e.Message }
func (e *MarketplaceError) Unwrap() error { return e.Err }

// HTTPGetFunc fetches raw bytes from an HTTP or HTTPS URL.
type HTTPGetFunc func(rawURL string, timeout time.Duration) ([]byte, error)

// CommandResult captures the exit code and standard streams of a subprocess.
type CommandResult struct {
	ExitCode       int
	Stdout, Stderr string
}

// CommandRunnerFunc runs a subprocess with the given arguments, environment, and timeout.
type CommandRunnerFunc func(argv []string, env []string, timeout time.Duration) (CommandResult, error)

// MarketplaceNet configures network and subprocess dependencies for marketplace operations.
type MarketplaceNet struct {
	Offline          bool
	OfficialIndexURL string
	HTTPGet          HTTPGetFunc
	Runner           CommandRunnerFunc
}

// InstallAppOptions configures InstallApp behavior.
type InstallAppOptions struct {
	SourceName, Version string
	Net                 MarketplaceNet
}

func mktErr(code, msg string, err error) error {
	return &MarketplaceError{Code: code, Message: msg, Err: err}
}

func mktFromTrust(err error) error {
	if err == nil {
		return nil
	}
	var me *MarketplaceError
	if errors.As(err, &me) {
		return me
	}
	var te *TrustError
	if errors.As(err, &te) {
		return mktErr(te.Code, te.Message, err)
	}
	return mktErr("TRUST_ERROR", err.Error(), err)
}

func isOffline(flag bool) bool { return flag || os.Getenv("DELIVERY_GATE_OFFLINE") == "1" }

// CurrentPlatform returns the normalized "<os>-<arch>" platform identifier.
func CurrentPlatform(osName, machine string) string {
	o, m := strings.ToLower(firstNonEmptyRT(strings.TrimSpace(osName), goruntime.GOOS)), strings.ToLower(firstNonEmptyRT(strings.TrimSpace(machine), goruntime.GOARCH))
	osPart, archPart := "linux", "amd64"
	if strings.HasPrefix(o, "win") {
		osPart = "windows"
	} else if o == "darwin" {
		osPart = "darwin"
	}
	if m == "arm64" || m == "aarch64" {
		archPart = "arm64"
	}
	return osPart + "-" + archPart
}

func mktHTTPGet(rawURL string, netCfg MarketplaceNet, timeout time.Duration) ([]byte, error) {
	if isOffline(netCfg.Offline) {
		return nil, mktErr("BLOCKED_INFRA", "offline:"+rawURL, nil)
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, mktErr("TRUST_ERROR", "bad URL:"+rawURL, err)
	}
	if netCfg.HTTPGet != nil {
		b, err := netCfg.HTTPGet(rawURL, timeout)
		var me *MarketplaceError
		if err != nil && !errors.As(err, &me) {
			return nil, mktErr("BLOCKED_INFRA", fmt.Sprintf("fetch failed:%s:%v", rawURL, err), err)
		}
		return b, err
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, mktErr("BLOCKED_INFRA", fmt.Sprintf("fetch failed:%s:%v", rawURL, err), err)
	}
	req.Header.Set("User-Agent", "delivery-gate/go")
	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		return nil, mktErr("BLOCKED_INFRA", fmt.Sprintf("fetch failed:%s:%v", rawURL, err), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, mktErr("BLOCKED_INFRA", fmt.Sprintf("fetch failed:%s:HTTP %d", rawURL, resp.StatusCode), nil)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, mktErr("BLOCKED_INFRA", fmt.Sprintf("fetch failed:%s:%v", rawURL, err), err)
	}
	return b, nil
}

func mktRunCmd(argv []string, netCfg MarketplaceNet, timeout time.Duration) (CommandResult, error) {
	env := append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if netCfg.Runner != nil {
		res, err := netCfg.Runner(argv, env, timeout)
		if err != nil {
			return CommandResult{}, mktErr("BLOCKED_INFRA", fmt.Sprintf("cmd failed:%s:%v", argv[0], err), err)
		}
		return res, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	configureSubprocess(cmd)
	cmd.Env = env
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &outBuf, &errBuf
	err := cmd.Run()
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return CommandResult{}, mktErr("BLOCKED_INFRA", fmt.Sprintf("cmd failed:%s:%v", argv[0], err), err)
		}
		return CommandResult{ExitCode: ee.ExitCode(), Stdout: outBuf.String(), Stderr: errBuf.String()}, nil
	}
	return CommandResult{Stdout: outBuf.String(), Stderr: errBuf.String()}, nil
}

func gitSourceURL(rawURL, ref string) (string, string, error) {
	u, rf := strings.TrimSpace(rawURL), strings.TrimSpace(ref)
	if u == "" || strings.HasPrefix(u, "-") {
		return "", "", mktErr("BLOCKED_INFRA", fmt.Sprintf("bad source url:%q", rawURL), nil)
	}
	if rf == "" || strings.HasPrefix(rf, "-") || strings.HasPrefix(rf, "/") || strings.ContainsAny(rf, "\\ \t\r\n") || strings.Contains(rf, "..") {
		return "", "", mktErr("BLOCKED_INFRA", fmt.Sprintf("bad ref:%q", ref), nil)
	}
	if m := trustSSHRe.FindStringSubmatch(u); m != nil {
		if strings.HasPrefix(m[1], "-") || strings.HasPrefix(m[2], "-") {
			return "", "", mktErr("BLOCKED_INFRA", fmt.Sprintf("bad source url:%q", rawURL), nil)
		}
		return u, rf, nil
	}
	p, err := url.Parse(u)
	if err != nil {
		return "", "", mktErr("BLOCKED_INFRA", fmt.Sprintf("bad source url:%q", rawURL), err)
	}
	sc := strings.ToLower(p.Scheme)
	if (sc != "https" && sc != "ssh") || p.Hostname() == "" || strings.HasPrefix(p.Hostname(), "-") || (p.User != nil && strings.HasPrefix(p.User.Username(), "-")) {
		return "", "", mktErr("BLOCKED_INFRA", fmt.Sprintf("bad source url:%q", rawURL), nil)
	}
	if sc == "ssh" || strings.HasSuffix(u, ".git") {
		return u, rf, nil
	}
	return strings.TrimRight(u, "/") + ".git", rf, nil
}

// FetchSourceBytes fetches a relative file from an HTTPS or Git source repository.
func FetchSourceBytes(src map[string]any, rel string, netCfg MarketplaceNet) ([]byte, error) {
	if isOffline(netCfg.Offline) {
		return nil, mktErr("BLOCKED_INFRA", "offline", nil)
	}
	r, err := trustRel(strings.TrimLeft(rel, "/"), "path")
	if err != nil {
		return nil, mktFromTrust(err)
	}
	if strings.HasPrefix(r, "-") {
		return nil, mktErr("TAMPER_DETECTED", fmt.Sprintf("bad path:%q", r), nil)
	}
	repo, uStr, ref := strVal(src["repo"]), strings.TrimSpace(strVal(src["url"])), firstNonEmptyRT(strings.TrimSpace(strVal(src["ref"])), "main")
	if repo == "" && !strings.HasPrefix(uStr, "ssh://") && !trustSSHRe.MatchString(uStr) {
		tgt := uStr
		if !(r == "index.json" && strings.HasSuffix(uStr, "/index.json")) {
			base := uStr
			if idx := strings.LastIndexByte(base, '/'); !strings.HasSuffix(base, "/") && idx >= 0 {
				base = base[:idx+1]
			}
			tgt = resolveURLJoin(base, r)
		}
		return mktHTTPGet(tgt, netCfg, 30*time.Second)
	}
	gu, rf, err := gitSourceURL(uStr, ref)
	if err != nil {
		return nil, err
	}
	if netCfg.Runner != nil {
		if res, rerr := mktRunCmd([]string{"git", "archive", "--remote=" + gu, rf, "--", r}, netCfg, 30*time.Second); rerr == nil && res.ExitCode == 0 {
			raw := []byte(res.Stdout)
			tr := tar.NewReader(bytes.NewReader(raw))
			for hdr, herr := tr.Next(); herr == nil; hdr, herr = tr.Next() {
				if hdr.Typeflag == tar.TypeReg {
					if b, berr := io.ReadAll(tr); berr == nil {
						return b, nil
					}
				}
			}
			return raw, nil
		}
	}
	tmp, err := os.MkdirTemp("", "dg-git-*")
	if err != nil {
		return nil, mktErr("BLOCKED_INFRA", "tempdir failed", err)
	}
	defer os.RemoveAll(tmp)
	res, err := mktRunCmd([]string{"git", "clone", "--depth", "1", "--branch", rf, "--", gu, tmp}, netCfg, 30*time.Second)
	if err != nil || res.ExitCode != 0 {
		return nil, mktErr("BLOCKED_INFRA", fmt.Sprintf("git fetch failed:%s/%s", firstNonEmptyRT(repo, gu), r), err)
	}
	fp := filepath.Join(tmp, filepath.FromSlash(r))
	if st, err := os.Stat(fp); err != nil || !st.Mode().IsRegular() || !strings.HasPrefix(resolveAbs(fp), resolveAbs(tmp)+string(filepath.Separator)) || core.IsPathLink(fp) {
		return nil, mktErr("BLOCKED_INFRA", "missing "+r, err)
	}
	return os.ReadFile(fp)
}

func resolveURLJoin(base, ref string) string {
	if strings.HasPrefix(ref, "https://") || strings.HasPrefix(ref, "http://") {
		return ref
	}
	bu, err1 := url.Parse(base)
	ru, err2 := url.Parse(ref)
	if err1 == nil && err2 == nil && bu.Scheme != "" {
		return bu.ResolveReference(ru).String()
	}
	return path.Clean(path.Join(base, ref))
}

func fetchRefBytes(src map[string]any, target string, netCfg MarketplaceNet) ([]byte, error) {
	if strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "http://") {
		return mktHTTPGet(target, netCfg, 30*time.Second)
	}
	if src == nil {
		idxURL, err := ResolveOfficialIndexURL(netCfg.OfficialIndexURL, nil)
		if err != nil {
			return nil, mktFromTrust(err)
		}
		return mktHTTPGet(resolveURLJoin(idxURL, target), netCfg, 30*time.Second)
	}
	return FetchSourceBytes(src, target, netCfg)
}

func parseJSONObject(raw []byte, lbl, code string) (map[string]any, error) {
	var d map[string]any
	if err := json.Unmarshal(raw, &d); err != nil || d == nil {
		return nil, mktErr(code, fmt.Sprintf("bad %s:%v", lbl, err), err)
	}
	return d, nil
}

func loadSourceIndex(src map[string]any, netCfg MarketplaceNet) (map[string]any, error) {
	var raw []byte
	var err error
	if src == nil {
		u, uerr := ResolveOfficialIndexURL(netCfg.OfficialIndexURL, nil)
		if uerr != nil {
			return nil, mktFromTrust(uerr)
		}
		raw, err = mktHTTPGet(u, netCfg, 30*time.Second)
	} else {
		raw, err = FetchSourceBytes(src, "index.json", netCfg)
	}
	if err != nil {
		return nil, err
	}
	d, err := parseJSONObject(raw, "index", "BLOCKED_INFRA")
	if err != nil {
		return nil, err
	}
	if sc, ok := asIntStrict(d["schema"]); !ok || sc != 1 || !isMapVal(d["apps"]) {
		return nil, mktErr("BLOCKED_INFRA", "bad index", nil)
	}
	for appName, rawApp := range d["apps"].(map[string]any) {
		am, ok := rawApp.(map[string]any)
		if !ok {
			continue
		}
		if rawTags, has := am["tags"]; has && rawTags != nil {
			if err := core.ValidateKebabTags(rawTags, "CONFIG_ERROR"); err != nil {
				return nil, mktErr("CONFIG_ERROR", fmt.Sprintf("app %s: %s", appName, err.Error()), err)
			}
		}
		if rawVer, has := am["min_engine_version"]; has && rawVer != nil {
			if _, err := core.ValidateMinEngineVersion(rawVer, "CONFIG_ERROR"); err != nil {
				return nil, mktErr("CONFIG_ERROR", fmt.Sprintf("app %s: %s", appName, err.Error()), err)
			}
		}
	}
	if presetsMap, ok := d["presets"].(map[string]any); ok {
		for presetName, rawPreset := range presetsMap {
			pm, ok := rawPreset.(map[string]any)
			if !ok {
				continue
			}
			if rawType, has := pm["preset_type"]; has && rawType != nil {
				pt, err := core.ValidatePresetType(rawType, "CONFIG_ERROR")
				if err != nil {
					return nil, mktErr("CONFIG_ERROR", fmt.Sprintf("preset %s: %s", presetName, err.Error()), err)
				}
				if src == nil && pt == "project" {
					return nil, mktErr("CONFIG_ERROR", fmt.Sprintf("official preset %s cannot have preset_type=project", presetName), nil)
				}
			}
			if rawFolder, has := pm["folder"]; has && rawFolder != nil {
				if _, err := core.ValidatePresetFolder(rawFolder, "CONFIG_ERROR"); err != nil {
					return nil, mktErr("CONFIG_ERROR", fmt.Sprintf("preset %s: %s", presetName, err.Error()), err)
				}
			}
		}
	}
	if rawTags, has := d["tags"]; has && rawTags != nil {
		if err := core.ValidateKebabTags(rawTags, "CONFIG_ERROR"); err != nil {
			return nil, mktErr("CONFIG_ERROR", err.Error(), err)
		}
	}
	if tags := CollectCatalogTags(d); len(tags) > 0 {
		anyTags := make([]any, len(tags))
		for i, t := range tags {
			anyTags[i] = t
		}
		d["tags"] = anyTags
	}
	return d, nil
}

func lookupIndexApp(idx map[string]any, name string) (string, map[string]any, bool) {
	apps, _ := idx["apps"].(map[string]any)
	if m, ok := apps[name].(map[string]any); ok {
		return name, maps.Clone(m), true
	}
	for k, v := range apps {
		if m, ok := v.(map[string]any); ok {
			if als, ok := m["aliases"].([]any); ok && slices.ContainsFunc(als, func(a any) bool { return strVal(a) == name }) {
				return k, maps.Clone(m), true
			}
		}
	}
	return "", nil, false
}

func verifyDataSHA256(data []byte, expRaw any, lbl string) (string, error) {
	exp, sum := strings.ToLower(strings.TrimSpace(strVal(expRaw))), sha256.Sum256(data)
	if !trustHex64Re.MatchString(exp) || hex.EncodeToString(sum[:]) != exp {
		return "", mktErr("TAMPER_DETECTED", "sha256 mismatch:"+lbl, nil)
	}
	return exp, nil
}

func applyReadonlyTree(dst string) {
	var out []string
	_ = filepath.WalkDir(dst, func(p string, d os.DirEntry, err error) error {
		if err != nil || core.IsPathLink(p) {
			return nil
		}
		if d.IsDir() {
			out = append(out, p)
		} else if st, serr := os.Lstat(p); serr == nil {
			_ = SetReadonly(p, st.Mode().Perm()&0o111 != 0)
		}
		return nil
	})
	for i := len(out) - 1; i >= 0; i-- {
		_ = SetReadonly(out[i], false)
	}
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		tgt := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(tgt, 0o700)
		}
		st, bErr := os.Lstat(p)
		b, rErr := os.ReadFile(p)
		if err := errors.Join(bErr, rErr, os.MkdirAll(filepath.Dir(tgt), 0o700)); err != nil {
			return err
		}
		return os.WriteFile(tgt, b, st.Mode().Perm()|0o600)
	})
}

func cleanupStaleInstalledBackups(dst string) {
	parent := filepath.Dir(dst)
	prefix := filepath.Base(dst) + ".old."
	entries, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), prefix) {
			p := filepath.Join(parent, ent.Name())
			_ = ClearReadonlyTree(p)
			_ = os.RemoveAll(p)
		}
	}
}

func uniqueBackupDirPath(dst string) string {
	base := fmt.Sprintf("%s.old.%d", dst, time.Now().UTC().UnixNano())
	if !pathExists(base) {
		return base
	}
	for seq := 1; ; seq++ {
		cand := fmt.Sprintf("%s.%d", base, seq)
		if !pathExists(cand) {
			return cand
		}
	}
}

func copyFileWithMode(src, dst string) error {
	st, bErr := os.Lstat(src)
	b, rErr := os.ReadFile(src)
	if err := errors.Join(bErr, rErr, os.MkdirAll(filepath.Dir(dst), 0o700)); err != nil {
		return err
	}
	return os.WriteFile(dst, b, st.Mode().Perm()|0o600)
}

func swapInstalledDirInPlace(stg, dst, backup string, renameFn func(oldpath, newpath string) error) error {
	if err := os.MkdirAll(backup, 0o700); err != nil {
		applyReadonlyTree(dst)
		return err
	}
	var moved []string
	var dstDirs []string
	restoreMoved := func() {
		for i := len(moved) - 1; i >= 0; i-- {
			rel := moved[i]
			srcFile := filepath.Join(backup, rel)
			dstFile := filepath.Join(dst, rel)
			_ = os.MkdirAll(filepath.Dir(dstFile), 0o700)
			if err := renameFn(srcFile, dstFile); err != nil {
				_ = copyFileWithMode(srcFile, dstFile)
			}
		}
		_ = ClearReadonlyTree(backup)
		_ = os.RemoveAll(backup)
		applyReadonlyTree(dst)
	}
	walkDstErr := filepath.WalkDir(dst, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if p == dst {
			return nil
		}
		if d.IsDir() {
			dstDirs = append(dstDirs, p)
			return nil
		}
		rel, err := filepath.Rel(dst, p)
		if err != nil {
			return err
		}
		bakPath := filepath.Join(backup, rel)
		if err := os.MkdirAll(filepath.Dir(bakPath), 0o700); err != nil {
			return err
		}
		if err := renameFn(p, bakPath); err != nil {
			return err
		}
		moved = append(moved, rel)
		return nil
	})
	if walkDstErr != nil {
		restoreMoved()
		return walkDstErr
	}
	var installed []string
	walkStgErr := filepath.WalkDir(stg, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(stg, p)
		if err != nil {
			return err
		}
		dstFile := filepath.Join(dst, rel)
		if err := os.MkdirAll(filepath.Dir(dstFile), 0o700); err != nil {
			return err
		}
		if err := renameFn(p, dstFile); err != nil {
			if cerr := copyFileWithMode(p, dstFile); cerr != nil {
				return cerr
			}
		}
		installed = append(installed, rel)
		return nil
	})
	if walkStgErr != nil {
		for i := len(installed) - 1; i >= 0; i-- {
			fp := filepath.Join(dst, installed[i])
			_ = ClearReadonly(fp)
			_ = os.Remove(fp)
		}
		restoreMoved()
		return walkStgErr
	}
	for i := len(dstDirs) - 1; i >= 0; i-- {
		_ = os.Remove(dstDirs[i])
	}
	applyReadonlyTree(dst)
	_ = ClearReadonlyTree(backup)
	_ = os.RemoveAll(backup)
	return nil
}

func swapInstalledDir(stg, dst string) error {
	return swapInstalledDirWithRename(stg, dst, os.Rename)
}

func swapInstalledDirWithRename(stg, dst string, renameFn func(oldpath, newpath string) error) error {
	if renameFn == nil {
		renameFn = os.Rename
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	cleanupStaleInstalledBackups(dst)
	if _, err := os.Stat(stg); err != nil {
		return err
	}
	var backup string
	if _, err := os.Stat(dst); err == nil {
		_ = ClearReadonlyTree(dst)
		backup = uniqueBackupDirPath(dst)
		if err := renameFn(dst, backup); err != nil {
			if isFileLockError(err) {
				return swapInstalledDirInPlace(stg, dst, backup, renameFn)
			}
			applyReadonlyTree(dst)
			return err
		}
	}
	swapErr := renameFn(stg, dst)
	if swapErr != nil {
		_ = os.RemoveAll(dst)
		swapErr = copyTree(stg, dst)
	}
	if swapErr != nil {
		_ = ClearReadonlyTree(dst)
		_ = os.RemoveAll(dst)
		if backup != "" {
			_ = renameFn(backup, dst)
			applyReadonlyTree(dst)
		}
		return swapErr
	}
	applyReadonlyTree(dst)
	if backup != "" {
		_ = ClearReadonlyTree(backup)
		_ = os.RemoveAll(backup)
	}
	return nil
}

func buildFileHashMap(root string) (map[string]any, error) {
	fmap := map[string]any{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return werr
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		sh, err := SHA256File(p)
		if err != nil {
			return mktFromTrust(err)
		}
		fmap[filepath.ToSlash(rel)] = sh
		return nil
	})
	return fmap, err
}

type stagedAppPlan struct {
	name, kind, uncommit, stageDir string
	entry                          map[string]any
}

func (p *stagedAppPlan) cleanupStage() {
	if p != nil && p.stageDir != "" {
		_ = ClearReadonlyTree(p.stageDir)
		_ = os.RemoveAll(p.stageDir)
	}
}

// InstallApp downloads, verifies, and installs an app from official or configured sources.
func InstallApp(homeDir, nameOrURL string, opts InstallAppOptions) (map[string]any, error) {
	tgt := strings.TrimSpace(nameOrURL)
	var so map[string]any
	sources, err := LoadSources(homeDir)
	if err != nil {
		return nil, mktFromTrust(err)
	}
	if opts.SourceName != "" {
		idx := slices.IndexFunc(sources, func(s map[string]any) bool { return strVal(s["name"]) == opts.SourceName })
		if idx < 0 {
			return nil, mktErr("NOT_FOUND", "unknown source:"+opts.SourceName, nil)
		}
		so = sources[idx]
	} else if strings.ContainsAny(tgt, "/:") {
		spec, err := NormalizeSourceURL(tgt, NormalizeSourceOptions{})
		if err != nil {
			return nil, mktFromTrust(err)
		}
		so = map[string]any{"name": spec.Name, "url": spec.URL, "repo": nil, "ref": spec.Ref, "auth": spec.Auth}
		if spec.Repo != nil {
			so["repo"] = *spec.Repo
		}
		tgt = spec.Name
	}
	idxData, err := loadSourceIndex(so, opts.Net)
	if err != nil {
		return nil, err
	}
	cn, im, found := lookupIndexApp(idxData, tgt)
	if !found && so == nil && opts.SourceName == "" {
		for _, s := range sources {
			sIdx, serr := loadSourceIndex(s, opts.Net)
			if serr != nil {
				return nil, serr
			}
			if n, m, ok := lookupIndexApp(sIdx, tgt); ok {
				cn, im, so, found = n, m, s, true
				break
			}
		}
	}
	if !found {
		return nil, mktErr("UNTRUSTED_APP", "untrusted app:"+tgt, nil)
	}
	if opts.Version != "" && strVal(im["version"]) != "" && strVal(im["version"]) != opts.Version {
		return nil, mktErr("NOT_FOUND", "version mismatch:"+cn, nil)
	}
	pl, err := stageAppFromIndex(homeDir, cn, im, so, opts)
	if err != nil {
		return nil, err
	}
	if _, err := UpdateAppsLock(homeDir, func(d map[string]any) error {
		return applyStagedApps(homeDir, d["apps"].(map[string]any), []*stagedAppPlan{pl}, nil, true)
	}); err != nil {
		pl.cleanupStage()
		_ = GCRevisions(homeDir, GCOptions{UncommittedPaths: []string{pl.uncommit}})
		return nil, mktFromTrust(err)
	}
	_ = GCRevisions(homeDir, GCOptions{})
	return appResultMap(pl), nil
}

func stageAppFromIndex(homeDir, cn string, im, so map[string]any, opts InstallAppOptions) (*stagedAppPlan, error) {
	murl := firstNonEmptyRT(strVal(im["manifest_url"]), "apps/"+cn+"/app.json")
	mb, err := fetchRefBytes(so, murl, opts.Net)
	if err != nil {
		return nil, err
	}
	if _, err := verifyDataSHA256(mb, im["manifest_sha256"], cn+"/app.json"); err != nil {
		return nil, err
	}
	mf, err := parseJSONObject(mb, "app.json", "TAMPER_DETECTED")
	if err != nil {
		return nil, err
	}
	if sc, ok := asIntStrict(mf["schema"]); !ok || sc != 1 || strVal(mf["name"]) != cn {
		return nil, mktErr("TAMPER_DETECTED", "bad app.json:"+cn, nil)
	}
	if av, ok := asIntStrict(mf["api_version"]); !ok || av != 1 {
		return nil, mktErr("TAMPER_DETECTED", "bad app.json:"+cn, nil)
	}
	if _, err := ValidateAppManifest(mf, cn); err != nil {
		return nil, mktFromTrust(err)
	}
	plat := CurrentPlatform("", "")
	arts, _ := mf["artifacts"].(map[string]any)
	if len(arts) == 0 {
		arts, _ = im["artifacts"].(map[string]any)
	}
	sfiles, _ := mf["files"].(map[string]any)
	am, hasArt := arts[plat].(map[string]any)
	artReady, mbase := hasArt && strings.TrimSpace(strVal(am["sha256"])) != "", ""
	if idx := strings.LastIndexByte(murl, '/'); idx >= 0 {
		mbase = murl[:idx+1]
	}
	tmp, err := os.MkdirTemp("", "dg-install-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = ClearReadonlyTree(tmp); _ = os.RemoveAll(tmp) }()
	stg, err := NewAppStageDir(homeDir, cn)
	if err != nil {
		return nil, mktFromTrust(err)
	}
	stagedHanded := false
	defer func() {
		if !stagedHanded {
			_ = ClearReadonlyTree(stg)
			_ = os.RemoveAll(stg)
		}
	}()
	dl, kind, ep := filepath.Join(tmp, "d"), "presets", ""
	if err := os.MkdirAll(dl, 0o700); err != nil {
		return nil, err
	}
	if artReady {
		kind = "artifact"
		aurl := strVal(am["url"])
		ab, err := fetchRefBytes(so, aurl, opts.Net)
		if err != nil {
			return nil, err
		}
		if _, err := verifyDataSHA256(ab, am["sha256"], cn+":"+plat); err != nil {
			return nil, err
		}
		aPath := aurl
		if au, err := url.Parse(aurl); err == nil && au.Path != "" {
			aPath = au.Path
		}
		ap := filepath.Join(dl, path.Base(aPath))
		if err := os.WriteFile(ap, ab, 0o600); err != nil {
			return nil, err
		}
		if _, err := SafeExtractArchive(ap, stg); err != nil {
			return nil, mktFromTrust(err)
		}
		if ep = strVal(am["entrypoint"]); ep != "" {
			if _, err := trustRel(ep, cn); err != nil {
				return nil, mktFromTrust(err)
			}
		}
		for _, doc := range trustDocFiles {
			if expSHA, ok := sfiles[doc]; ok {
				dp := filepath.Join(stg, doc)
				fetched := !(pathExists(dp) && !core.IsPathLink(dp))
				var db []byte
				if fetched {
					if db, err = fetchRefBytes(so, resolveURLJoin(mbase, doc), opts.Net); err != nil {
						return nil, err
					}
				} else if db, err = os.ReadFile(dp); err != nil {
					return nil, err
				}
				if _, err := verifyDataSHA256(db, expSHA, cn+"/"+doc); err != nil {
					return nil, err
				}
				if fetched {
					if err := os.WriteFile(dp, db, 0o600); err != nil {
						return nil, err
					}
				}
			}
		}
	} else if isPureSkillManifest(mf) {
		kind = "skill"
		ep = ""
		skillFiles := sfiles
		if len(skillFiles) == 0 {
			skillFiles, _ = im["files"].(map[string]any)
		}
		keys := slices.Sorted(maps.Keys(skillFiles))
		for _, rp := range keys {
			rel, err := trustRel(rp, cn)
			if err != nil {
				return nil, mktFromTrust(err)
			}
			fb, err := fetchRefBytes(so, resolveURLJoin(mbase, rel), opts.Net)
			if err != nil {
				return nil, err
			}
			if _, err := verifyDataSHA256(fb, skillFiles[rp], cn+"/"+rel); err != nil {
				return nil, err
			}
			tp := filepath.Join(stg, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(tp), 0o700); err != nil {
				return nil, err
			}
			if err := os.WriteFile(tp, fb, 0o600); err != nil {
				return nil, err
			}
		}
		if ap := filepath.Join(stg, "app.json"); !pathExists(ap) {
			if err := os.WriteFile(ap, mb, 0o600); err != nil {
				return nil, err
			}
		}
		if err := ValidateSkillTree(stg); err != nil {
			return nil, mktFromTrust(err)
		}
	} else if len(sfiles) > 0 {
		kind = "script"
		keys := slices.Sorted(maps.Keys(sfiles))
		for _, rp := range keys {
			rel, err := trustRel(rp, cn)
			if err != nil {
				return nil, mktFromTrust(err)
			}
			fb, err := fetchRefBytes(so, resolveURLJoin(mbase, rel), opts.Net)
			if err != nil {
				return nil, err
			}
			if _, err := verifyDataSHA256(fb, sfiles[rp], cn+"/"+rel); err != nil {
				return nil, err
			}
			tp := filepath.Join(stg, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(tp), 0o700); err != nil {
				return nil, err
			}
			if err := os.WriteFile(tp, fb, 0o600); err != nil {
				return nil, err
			}
		}
		if isDeclarativeOnlyGuard(mf) {
			ep = ""
		} else {
			ep = strings.TrimSpace(strVal(mf["entrypoint"]))
			if ep == "" && len(toStringSlice(mf["command"])) == 0 {
				if !slices.Contains(trustDocFiles, keys[0]) {
					ep = keys[0]
				} else {
					return nil, mktErr("CONFIG_ERROR", "bad app.json:"+cn+": missing entrypoint", nil)
				}
			}
			if ep != "" {
				epRel, err := trustRel(ep, cn)
				if err != nil {
					return nil, mktFromTrust(err)
				}
				epPath := filepath.Join(stg, filepath.FromSlash(epRel))
				if st, serr := os.Stat(epPath); serr == nil && !st.IsDir() {
					if err := os.Chmod(epPath, 0o700); err != nil {
						return nil, err
					}
				}
			}
		}
	} else if hasArt {
		return nil, mktErr("TAMPER_DETECTED", "sha256 mismatch:"+cn+":"+plat, nil)
	} else if len(arts) > 0 {
		return nil, mktErr("NOT_FOUND", "unsupported platform:"+cn+":"+plat, nil)
	}
	if ap := filepath.Join(stg, "app.json"); !pathExists(ap) {
		if err := os.WriteFile(ap, mb, 0o600); err != nil {
			return nil, err
		}
	}
	var fmap map[string]any
	var rev, relDir, uncommit, keepStage string
	if kind != "presets" {
		staged, err := StageAppRevision(homeDir, cn, stg)
		stagedHanded = true
		if err != nil {
			return nil, mktFromTrust(err)
		}
		fmap, rev, relDir = staged.Files, staged.Revision, staged.RelDir
		if !staged.Reused {
			uncommit = staged.AbsDir
		}
	} else {
		var err error
		if fmap, err = buildFileHashMap(stg); err != nil {
			return nil, err
		}
		stagedHanded, keepStage = true, stg
	}
	srcName, srcURL := "official", ""
	if so != nil {
		srcName, srcURL = strVal(so["name"]), strVal(so["url"])
	} else {
		srcURL, _ = ResolveOfficialIndexURL(opts.Net.OfficialIndexURL, nil)
	}
	le := map[string]any{
		"version": firstNonEmptyRT(strVal(mf["version"]), strVal(im["version"])), "api_version": 1,
		"source": srcName, "source_url": srcURL, "kind": kind, "platform": plat,
		"entrypoint": ep, "files": fmap, "installed_at": time.Now().UTC().Format(time.RFC3339),
	}
	if rev != "" {
		le["revision"], le["dir"] = rev, relDir
	}
	return &stagedAppPlan{name: cn, entry: le, kind: kind, uncommit: uncommit, stageDir: keepStage}, nil
}
