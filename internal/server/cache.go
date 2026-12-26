package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
	"github.com/hanzhad/delivery-gate/internal/runtime"
)

const maxDocReadBytes = 2 << 20

type fileStamp struct {
	rel     string
	exists  bool
	modNano int64
	size    int64
	mode    fs.FileMode
}

type manifestCacheEntry struct {
	revKey    string
	lockStamp fileStamp
	appStamps []fileStamp
	manifest  M
	err       error
}

type usageCacheEntry struct {
	stamps     []fileStamp
	globalUsed map[string]bool
	projUsed   map[string][]M
}

type serverCache struct {
	mu          sync.Mutex
	manifests   map[string]manifestCacheEntry
	usage       *usageCacheEntry
	readmeMem   map[string][]byte
	catalogSHAs map[string]string
}

func newServerCache() *serverCache {
	return &serverCache{
		manifests:   map[string]manifestCacheEntry{},
		readmeMem:   map[string][]byte{},
		catalogSHAs: map[string]string{},
	}
}

func statFileStamp(p, rel string) fileStamp {
	info, err := os.Lstat(p)
	if err != nil {
		return fileStamp{rel: rel}
	}
	return fileStamp{rel: rel, exists: true, modNano: info.ModTime().UnixNano(), size: info.Size(), mode: info.Mode()}
}

func dirFileStamps(dir string) []fileStamp {
	rootInfo, err := os.Lstat(dir)
	if err != nil {
		return []fileStamp{{rel: "."}}
	}
	out := []fileStamp{{rel: ".", exists: true, modNano: rootInfo.ModTime().UnixNano(), size: rootInfo.Size(), mode: rootInfo.Mode()}}
	if !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return out
	}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil || p == dir {
			return nil
		}
		info, iErr := d.Info()
		rel, rErr := filepath.Rel(dir, p)
		if iErr != nil || rErr != nil {
			return nil
		}
		out = append(out, fileStamp{rel: filepath.ToSlash(rel), exists: true, modNano: info.ModTime().UnixNano(), size: info.Size(), mode: info.Mode()})
		return nil
	})
	slices.SortFunc(out, func(a, b fileStamp) int { return strings.Compare(a.rel, b.rel) })
	return out
}

func equalStamps(a, b []fileStamp) bool { return slices.Equal(a, b) }

func cloneAny(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return cloneMap(x)
	case []any:
		out := make([]any, len(x))
		for i, it := range x {
			out[i] = cloneAny(it)
		}
		return out
	case []string:
		return slices.Clone(x)
	default:
		return v
	}
}

func cloneMap(m M) M {
	if m == nil {
		return nil
	}
	out := make(M, len(m))
	for k, v := range m {
		out[k] = cloneAny(v)
	}
	return out
}

func cloneBoolMap(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func cloneProjUsage(m map[string][]M) map[string][]M {
	out := make(map[string][]M, len(m))
	for k, list := range m {
		cp := make([]M, len(list))
		for i, ent := range list {
			cp[i] = cloneMap(ent)
		}
		out[k] = cp
	}
	return out
}

func (s *Server) ensureCache() *serverCache {
	if s.cache == nil {
		s.cache = newServerCache()
	}
	return s.cache
}

func (s *Server) snapshotFromLock(lock M) *runtime.AppsLockSnapshot {
	if lock == nil {
		snap, err := runtime.ReadAppsLockSnapshot(s.Env.HomeDir)
		if err != nil {
			return nil
		}
		return snap
	}
	snap, err := runtime.NewSnapshotFromMap(s.Env.HomeDir, lock)
	if err != nil {
		return nil
	}
	return snap
}

func appManifestRevKey(appName string, lockEnt M) string {
	if len(lockEnt) == 0 {
		return appName + "\x00unlocked"
	}
	raw, _ := json.Marshal(lockEnt["files"])
	sum := sha256.Sum256(raw)
	return appName + "\x00" + strF(lockEnt, "revision") + "\x00" + strF(lockEnt, "dir") + "\x00" + hex.EncodeToString(sum[:8])
}

// loadVerifiedManifest returns a cached verified manifest keyed by revision/digest, lock, and app file stamps.
func (s *Server) loadVerifiedManifest(appName string, lock M) (M, error) {
	if _, err := runtime.SafeIdentifier(appName); err != nil {
		return nil, err
	}
	snap := s.snapshotFromLock(lock)
	var lockEnt M
	var appDir string
	if snap != nil {
		lockEnt, _ = snap.AppEntry(appName)
		appDir, _ = snap.AppDir(appName)
	}
	c := s.ensureCache()
	revKey := appManifestRevKey(appName, lockEnt)
	lockStamp := statFileStamp(filepath.Join(s.Env.HomeDir, "apps.lock.json"), "apps.lock.json")
	var appStamps []fileStamp
	if appDir != "" {
		appStamps = dirFileStamps(appDir)
	}
	c.mu.Lock()
	if ent, ok := c.manifests[appName]; ok && ent.revKey == revKey && ent.lockStamp == lockStamp && equalStamps(ent.appStamps, appStamps) {
		mf, err := cloneMap(ent.manifest), ent.err
		c.mu.Unlock()
		return mf, err
	}
	c.mu.Unlock()
	var mf M
	var err error
	if snap != nil {
		if va, vErr := snap.VerifyApp(appName); vErr == nil {
			mf = va.Manifest
		} else {
			err = vErr
		}
	} else {
		mf, err = runtime.LoadVerifiedAppManifest(s.Env.HomeDir, appName, lock)
	}
	c.mu.Lock()
	c.manifests[appName] = manifestCacheEntry{revKey: revKey, lockStamp: lockStamp, appStamps: appStamps, manifest: cloneMap(mf), err: err}
	c.mu.Unlock()
	return cloneMap(mf), err
}

func homeConfigCoreMap(hc runtime.HomeConfig) M {
	m := M{}
	if hc.Version != 0 {
		m["version"] = hc.Version
	}
	if hc.Presets != nil {
		m["presets"] = hc.Presets
	}
	if hc.Roles != nil {
		m["roles"] = hc.Roles
	}
	if hc.Apps != nil {
		m["apps"] = hc.Apps
	}
	return m
}

// resolveGlobalConfig loads $DELIVERY_GATE_HOME/config.json once using the cached manifest loader.
func (s *Server) resolveGlobalConfig(lock M) (runtime.HomeConfig, core.ProjectConfig, error) {
	hc, err := runtime.LoadHomeConfig(s.Env.HomeDir)
	if err != nil {
		return runtime.HomeConfig{}, core.ProjectConfig{}, err
	}
	if lock == nil {
		if lock, err = runtime.ReadAppsLock(s.Env.HomeDir); err != nil {
			return hc, core.ProjectConfig{}, err
		}
	}
	var tamperErr error
	captureTamper := func(e error) {
		var te *runtime.TrustError
		if tamperErr == nil && errors.As(e, &te) && te.Code == "TAMPER_DETECTED" {
			tamperErr = e
		}
	}
	snap := s.snapshotFromLock(lock)
	cfg, pErr := core.ParseGlobalConfig(homeConfigCoreMap(hc), core.ParseOptions{
		AppManifestLoader: func(appName string) (M, error) {
			mf, lErr := s.loadVerifiedManifest(appName, lock)
			captureTamper(lErr)
			return mf, lErr
		},
		PresetLoader: func(provider, name string) (M, error) {
			var pPath string
			var vErr error
			if snap != nil {
				if vp, err := snap.VerifyPreset(provider, name, nil); err == nil {
					pPath = vp.Path
				} else {
					vErr = err
				}
			} else {
				pPath, vErr = runtime.VerifyInstalledPreset(s.Env.HomeDir, provider, name, lock, nil)
			}
			captureTamper(vErr)
			if vErr != nil {
				return nil, vErr
			}
			return core.ReadConfigJSON(pPath, "CONFIG_ERROR")
		},
	})
	if tamperErr != nil {
		return hc, core.ProjectConfig{}, tamperErr
	}
	return hc, cfg, pErr
}

func (s *Server) usageStamps(known []runtime.KnownProject) []fileStamp {
	stamps := make([]fileStamp, 0, 3+len(known))
	stamps = append(stamps,
		statFileStamp(filepath.Join(s.Env.HomeDir, "apps.lock.json"), "apps.lock.json"),
		statFileStamp(filepath.Join(s.Env.HomeDir, "config.json"), "config.json"),
		statFileStamp(filepath.Join(s.Env.StateDir, runtime.KnownProjectsFilename), runtime.KnownProjectsFilename),
	)
	for _, kp := range known {
		stamps = append(stamps, statFileStamp(filepath.Join(kp.ProjectRoot, ".delivery-gate", "config.json"), "project:"+kp.ProjectSlug))
	}
	slices.SortFunc(stamps, func(a, b fileStamp) int { return strings.Compare(a.rel, b.rel) })
	return stamps
}

func hasNonEmptyRegularFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular() && st.Size() > 0
}

func readSafeAppDoc(appDir, realRoot, filename string) (string, bool) {
	target := filepath.Join(appDir, filename)
	lstat, err := os.Lstat(target)
	if err != nil || lstat.Mode()&os.ModeSymlink != 0 || !lstat.Mode().IsRegular() || lstat.Size() > maxDocReadBytes {
		return "", false
	}
	realTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		return "", false
	}
	relCheck, err := filepath.Rel(realRoot, realTarget)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) || filepath.IsAbs(relCheck) {
		return "", false
	}
	data, err := os.ReadFile(realTarget)
	if err != nil || len(data) == 0 {
		return "", false
	}
	return string(data), true
}

func (s *Server) handleAppDocs(name string) (any, error) {
	if _, err := runtime.SafeIdentifier(name); err != nil {
		return nil, core.NewConfigError("INVALID_ARGS", "invalid app name")
	}
	snap, _ := runtime.ReadAppsLockSnapshot(s.Env.HomeDir)
	var lockEnt M
	var appDir string
	if snap != nil {
		lockEnt, _ = snap.AppEntry(name)
		appDir, _ = snap.AppDir(name)
	}
	lstat, err := os.Lstat(appDir)
	if appDir == "" || err != nil || lstat.Mode()&os.ModeSymlink != 0 || !lstat.IsDir() || len(lockEnt) == 0 {
		return nil, core.NewConfigError("NOT_FOUND", "unknown app:"+name)
	}
	realRoot, err := filepath.EvalSymlinks(appDir)
	if err != nil {
		return nil, core.NewConfigError("NOT_FOUND", "unknown app:"+name)
	}
	src, srcURL := strF(lockEnt, "source"), strF(lockEnt, "source_url")
	rm, hasRM := readSafeAppDoc(appDir, realRoot, "README.md")
	ag, hasAG := readSafeAppDoc(appDir, realRoot, "AGENTS.md")
	sk, hasSK := readSafeAppDoc(appDir, realRoot, "SKILL.md")
	return M{
		"ok": true, "app": name, "readme": rm, "agents_md": ag, "skill_md": sk,
		"has_readme": hasRM, "has_agents_md": hasAG, "has_skill_md": hasSK,
		"source": src, "source_url": srcURL, "github_url": githubURLFromSource(srcURL, "apps", name),
	}, nil
}

func isValidHexSHA(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func (s *Server) recordCatalogSHA(source, kind, name string, meta any) {
	m := mapOrNil(meta)
	if m == nil {
		return
	}
	sha := strings.ToLower(strF(m, "readme_sha256"))
	if sha == "" {
		sha = strings.ToLower(strF(m, "sha256"))
	}
	if !isValidHexSHA(sha) {
		return
	}
	c := s.ensureCache()
	c.mu.Lock()
	c.catalogSHAs[source+"/"+kind+"/"+name] = sha
	c.mu.Unlock()
}

func (s *Server) lookupCatalogSHA(source, kind, name string) string {
	c := s.ensureCache()
	c.mu.Lock()
	sha := c.catalogSHAs[source+"/"+kind+"/"+name]
	c.mu.Unlock()
	return sha
}

func rawGitHubDocURL(sourceURL, rel string) string {
	u, err := url.Parse(strings.TrimSpace(sourceURL))
	if err != nil || u.Scheme != "https" || strings.ToLower(u.Hostname()) != "github.com" {
		return ""
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 {
		return ""
	}
	repo, ref := strings.TrimSuffix(parts[1], ".git"), "main"
	if len(parts) >= 4 && (parts[2] == "tree" || parts[2] == "blob") && parts[3] != "" {
		ref = parts[3]
	}
	return fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s/%s", parts[0], repo, ref, rel)
}

func (s *Server) readInstalledStoreDoc(src, rel string) ([]byte, bool) {
	segs := strings.Split(rel, "/")
	if len(segs) != 3 || segs[0] != "apps" {
		return nil, false
	}
	appName, docName := segs[1], segs[2]
	if _, err := runtime.SafeIdentifier(appName); err != nil || docName == "" || docName == "." || docName == ".." {
		return nil, false
	}
	snap, _ := runtime.ReadAppsLockSnapshot(s.Env.HomeDir)
	if snap == nil {
		return nil, false
	}
	lockEnt, ok := snap.AppEntry(appName)
	if !ok || len(lockEnt) == 0 || strF(lockEnt, "source") != src {
		return nil, false
	}
	appDir, err := snap.AppDir(appName)
	if err != nil || appDir == "" {
		return nil, false
	}
	lstat, err := os.Lstat(appDir)
	if err != nil || lstat.Mode()&os.ModeSymlink != 0 || !lstat.IsDir() {
		return nil, false
	}
	realRoot, err := filepath.EvalSymlinks(appDir)
	if err != nil {
		return nil, false
	}
	content, ok := readSafeAppDoc(appDir, realRoot, docName)
	if !ok {
		return nil, false
	}
	return []byte(content), true
}

func atomicWriteFile0600(target string, data []byte) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".readme-*.tmp")
	if err != nil {
		return err
	}
	tmpName, cleanup := tmp.Name(), true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (s *Server) handleStoreReadme(r *http.Request) (any, error) {
	q := r.URL.Query()
	src, rawPath := strings.TrimSpace(q.Get("source")), strings.TrimSpace(q.Get("path"))
	nameParam, shaParam := strings.TrimSpace(q.Get("name")), strings.TrimSpace(q.Get("sha256"))
	if src != "" {
		if _, err := runtime.SafeIdentifier(src); err != nil {
			return nil, core.NewConfigError("INVALID_ARGS", "invalid source")
		}
	}
	rel, err := runtime.SafeRelPath(strings.TrimLeft(rawPath, "/"))
	if err != nil {
		return nil, core.NewConfigError("INVALID_ARGS", "invalid path")
	}
	if nameParam != "" {
		if _, err := runtime.SafeIdentifier(nameParam); err != nil {
			return nil, core.NewConfigError("INVALID_ARGS", "invalid name")
		}
	}
	if shaParam != "" && !isValidHexSHA(shaParam) {
		return nil, core.NewConfigError("INVALID_ARGS", "invalid sha256")
	}
	if src == "local" {
		b, readErr := runtime.ReadCatalogDoc(s.Env.HomeDir, src, rel, s.Net)
		return M{"ok": true, "source": src, "path": rel, "content": string(b)}, readErr
	}
	if b, ok := s.readInstalledStoreDoc(src, rel); ok {
		return M{"ok": true, "source": src, "path": rel, "content": string(b)}, nil
	}
	cacheSrc, cacheName, cacheKind := src, nameParam, "apps"
	if cacheSrc == "" {
		cacheSrc = "official"
	}
	if segs := strings.Split(rel, "/"); len(segs) >= 2 && (segs[0] == "apps" || segs[0] == "presets") {
		cacheKind = segs[0]
		if cacheName == "" {
			if _, idErr := runtime.SafeIdentifier(segs[1]); idErr == nil {
				cacheName = segs[1]
			}
		}
	}
	var cacheSHA, memKey, diskPath string
	if cacheName != "" && rel == cacheKind+"/"+cacheName+"/README.md" {
		cacheSHA = strings.ToLower(shaParam)
		if cacheSHA == "" {
			cacheSHA = s.lookupCatalogSHA(cacheSrc, cacheKind, cacheName)
		}
		if cacheSHA != "" {
			memKey = cacheSrc + "/" + cacheName + "/" + cacheSHA
			if s.Env.StateDir != "" {
				diskPath = filepath.Join(s.Env.StateDir, "cache", "readme", cacheSrc, cacheName, cacheSHA+".md")
			}
			c := s.ensureCache()
			c.mu.Lock()
			cached, hit := c.readmeMem[memKey]
			c.mu.Unlock()
			if hit {
				return M{"ok": true, "source": src, "path": rel, "content": string(cached)}, nil
			}
			if diskPath != "" {
				if st, statErr := os.Lstat(diskPath); statErr == nil && st.Mode()&os.ModeSymlink == 0 && st.Mode().IsRegular() && st.Size() <= maxDocReadBytes {
					if data, readErr := os.ReadFile(diskPath); readErr == nil {
						c.mu.Lock()
						c.readmeMem[memKey] = slices.Clone(data)
						c.mu.Unlock()
						return M{"ok": true, "source": src, "path": rel, "content": string(data)}, nil
					}
				}
			}
		}
	}
	var data []byte
	var fetchErr error
	if !s.Net.Offline && cacheSrc != "official" && s.Net.HTTPGet != nil {
		if rawURL := rawGitHubDocURL(s.sourceURLForName(cacheSrc), rel); rawURL != "" {
			data, fetchErr = s.Net.HTTPGet(rawURL, 15*time.Second)
		} else {
			data, fetchErr = runtime.ReadCatalogDoc(s.Env.HomeDir, src, rel, s.Net)
		}
	} else {
		data, fetchErr = runtime.ReadCatalogDoc(s.Env.HomeDir, src, rel, s.Net)
	}
	if fetchErr != nil {
		return nil, fetchErr
	}
	if memKey != "" {
		c := s.ensureCache()
		c.mu.Lock()
		c.readmeMem[memKey] = slices.Clone(data)
		c.mu.Unlock()
		if diskPath != "" {
			_ = atomicWriteFile0600(diskPath, data)
		}
	}
	return M{"ok": true, "source": src, "path": rel, "content": string(data)}, nil
}
