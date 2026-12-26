package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/hanzhad/delivery-gate/internal/core"
	"github.com/hanzhad/delivery-gate/internal/runtime"
	"github.com/hanzhad/delivery-gate/web"
)

// StrictCSP enforces zero inline scripts/styles and blocks framing or external origins.
const StrictCSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

type M = map[string]any

// Options configures the local Control Plane HTTP/JSON server.
type Options struct {
	Env                            runtime.RuntimeEnv
	Net                            runtime.MarketplaceNet
	Version, Token, CoreReleaseURL string
	StaticFS                       fs.FS
	HarnessSync                    runtime.HarnessSyncFunc
	PickDirectory                  func(ctx context.Context) (string, error)
	RelaunchFn                     func() error
	ReplaceFn                      func(oldPath, newPath string) error
}

// Server serves the Control Plane API and embedded UI over loopback.
type Server struct {
	Options
	handler    http.Handler
	cache      *serverCache
	upgradeJob *upgradeState
}

// New creates a Control Plane Server with security middleware and all v1 routes.
func New(opts Options) (*Server, error) {
	if opts.Env.HomeDir == "" {
		opts.Env = runtime.ResolveRuntimeEnv(nil)
	}
	if opts.StaticFS == nil {
		opts.StaticFS = web.DistFS()
	}
	if opts.Version = strings.TrimSpace(opts.Version); opts.Version == "" {
		opts.Version = runtime.Version
	}
	if opts.Token = strings.TrimSpace(opts.Token); opts.Token == "" {
		var b [16]byte
		_, _ = rand.Read(b[:])
		opts.Token = hex.EncodeToString(b[:])
	}
	s := &Server{Options: opts, cache: newServerCache(), upgradeJob: newUpgradeState(opts.Version)}
	mux, fsSrv := http.NewServeMux(), http.FileServerFS(s.StaticFS)
	mux.HandleFunc("/api/v1/{path...}", func(w http.ResponseWriter, r *http.Request) {
		if res, err := s.dispatchAPI(r); err != nil {
			writeErr(w, err)
		} else {
			writeJSON(w, 200, res)
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSON(w, 404, M{"ok": false, "code": "NOT_FOUND", "error": "unknown endpoint"})
			return
		}
		if clean := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/"); clean != "" {
			if _, err := fs.Stat(s.StaticFS, clean); err != nil {
				r.URL.Path = "/"
			}
		}
		fsSrv.ServeHTTP(w, r)
	})
	s.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", StrictCSP)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if strings.HasPrefix(r.URL.Path, "/api/") && slices.Contains(strings.Split(r.URL.Path, "/"), "..") {
			writeJSON(w, 400, M{"ok": false, "code": "INVALID_ARGS", "error": "path traversal is forbidden"})
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" && r.Method != "OPTIONS" {
			sfs, orig := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))), strings.TrimSpace(r.Header.Get("Origin"))
			badOrig := orig != ""
			if u, err := url.Parse(orig); badOrig && err == nil {
				badOrig = !strings.Contains("|127.0.0.1|localhost|::1|", "|"+strings.ToLower(u.Hostname())+"|")
			}
			if (sfs != "" && sfs != "same-origin" && sfs != "none") || badOrig || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-DG-Token")), []byte(s.Options.Token)) != 1 {
				writeJSON(w, 403, M{"ok": false, "code": "FORBIDDEN", "error": "CSRF or token check failed"})
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
	return s, nil
}
func (s *Server) Token() string         { return s.Options.Token }
func (s *Server) Handler() http.Handler { return s.handler }

// ListenLoopback binds strictly to 127.0.0.1 or ::1.
func ListenLoopback(host string, port int) (net.Listener, error) {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "" || h == "localhost" {
		h = "127.0.0.1"
	}
	h = strings.Trim(h, "[]")
	if port < 0 || port > 65535 || (h != "127.0.0.1" && h != "::1") {
		return nil, fmt.Errorf("forbidden loopback bind %q:%d", host, port)
	}
	return net.Listen("tcp", net.JoinHostPort(h, fmt.Sprintf("%d", port)))
}

// RunUI implements the `delivery-gate ui` / `serve` CLI subcommand.
func RunUI(ctx context.Context, c *runtime.CLIContext, args []string) int {
	flags := flag.NewFlagSet("ui", flag.ContinueOnError)
	flags.SetOutput(c.Stderr)
	host := flags.String("host", "127.0.0.1", "Loopback host")
	port := flags.Int("port", 0, "TCP port")
	staticDir := flags.String("static-dir", "", "Serve static UI assets from directory instead of embedded dist")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil {
		return 2
	}
	var staticFS fs.FS
	if rawDir := strings.TrimSpace(*staticDir); rawDir != "" {
		abs, err := filepath.Abs(rawDir)
		if err != nil {
			_, _ = fmt.Fprintf(c.Stderr, "error: invalid --static-dir %q: %v\n", rawDir, err)
			return 2
		}
		info, err := os.Stat(abs)
		if err != nil {
			_, _ = fmt.Fprintf(c.Stderr, "error: --static-dir %q: %v\n", abs, err)
			return 2
		}
		if !info.IsDir() {
			_, _ = fmt.Fprintf(c.Stderr, "error: --static-dir %q is not a directory\n", abs)
			return 2
		}
		staticFS = os.DirFS(abs)
	}
	ln, err := ListenLoopback(*host, *port)
	if err == nil {
		defer ln.Close()
		var srv *Server
		if srv, err = New(Options{Env: c.Env, Net: c.Net, StaticFS: staticFS, HarnessSync: c.HarnessSync}); err == nil {
			hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
			_, _ = fmt.Fprintf(c.Stdout, "delivery-gate ui listening on http://%s/\n", ln.Addr().String())
			sigCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			go func() { <-sigCtx.Done(); _ = hs.Close() }()
			err = hs.Serve(ln)
		}
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		_, _ = fmt.Fprintf(c.Stderr, "error: %v\n", err)
		return 1
	}
	return 0
}
func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
func writeErr(w http.ResponseWriter, err error) {
	code, msg, status := "ERROR", err.Error(), 500
	if me := (*runtime.MarketplaceError)(nil); errors.As(err, &me) {
		code, msg = me.Code, me.Message
	} else if te := (*runtime.TrustError)(nil); errors.As(err, &te) {
		code, msg = te.Code, te.Message
	} else if ce := (*core.ConfigError)(nil); errors.As(err, &ce) {
		code, msg = ce.Code, ce.Message
	}
	if st := map[string]int{"NOT_FOUND": 404, "NEEDS_OWNER": 403, "INVALID_ARGS": 400, "CONFIG_ERROR": 400, "TAMPER_DETECTED": 400, "EXISTS": 400, "BLOCKED_INFRA": 502}[code]; st != 0 {
		status = st
	}
	writeJSON(w, status, M{"ok": false, "code": code, "error": msg})
}
func decodeBody(r *http.Request, requireOwner bool) (M, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	body := M{}
	if err != nil {
		return nil, err
	}
	if s := strings.TrimSpace(string(raw)); s != "" && (json.Unmarshal([]byte(s), &body) != nil || body == nil) {
		return nil, core.NewConfigError("INVALID_ARGS", "expected JSON object")
	}
	if ok, _ := body["confirm_owner"].(bool); requireOwner && !ok {
		return nil, core.NewConfigError("NEEDS_OWNER", "confirm_owner: true required")
	}
	return body, nil
}
func strF(m M, k string) string { s, _ := m[k].(string); return strings.TrimSpace(s) }
func mapOrNil(v any) M          { m, _ := v.(M); return m }
func strSl(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, it := range arr {
		if s, ok := it.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}
	return out
}
func (s *Server) parseOpts(lock M) core.ParseOptions {
	snap := s.snapshotFromLock(lock)
	return core.ParseOptions{
		AppManifestLoader: func(a string) (M, error) { return s.loadVerifiedManifest(a, lock) },
		PresetLoader: func(prov, name string) (M, error) {
			if snap != nil {
				if vp, err := snap.VerifyPreset(prov, name, nil); err != nil {
					return nil, err
				} else {
					return core.ReadConfigJSON(vp.Path, "CONFIG_ERROR")
				}
			}
			if p, err := runtime.VerifyInstalledPreset(s.Env.HomeDir, prov, name, lock, nil); err != nil {
				return nil, err
			} else {
				return core.ReadConfigJSON(p, "CONFIG_ERROR")
			}
		},
	}
}
func (s *Server) dispatchAPI(r *http.Request) (any, error) {
	p := strings.Trim(r.PathValue("path"), "/")
	key := r.Method + " " + p
	syncG := func() (runtime.SyncGlobalResult, error) {
		return runtime.SyncGlobalRules(r.Context(), runtime.SyncRulesOptions{Env: &s.Env, HarnessSync: s.HarnessSync})
	}
	switch key {
	case "GET health":
		out := M{"ok": true, "api_version": 1, "version": s.Version, "home_dir": s.Env.HomeDir, "state_dir": s.Env.StateDir, "platform": runtime.CurrentPlatform("", ""), "capabilities": M{"pick_directory": s.PickDirectory != nil, "relaunch": s.RelaunchFn != nil}}
		if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
			out["session_token"] = s.Options.Token
		}
		return out, nil
	case "GET projects":
		projs, _, err := runtime.PruneMissingKnownProjects(s.Env.StateDir)
		return M{"ok": true, "projects": slices.Clone(projs)}, err
	case "GET global":
		return s.handleGlobalGet()
	case "GET global/env":
		return s.handleGlobalEnvGet()
	case "PUT global/env":
		return s.handleGlobalEnvPut(r)
	case "POST global/rules-sync":
		return syncG()
	case "GET store/catalog":
		return s.handleStoreCatalog()
	case "GET store/readme":
		return s.handleStoreReadme(r)
	case "GET store/sources":
		srcs, err := runtime.ListSources(s.Env.HomeDir)
		return M{"ok": true, "sources": slices.Clone(srcs)}, err
	case "GET presets/inspect":
		return s.handlePresetInspect(r)
	case "GET updates/upgrade/status":
		return s.upgradeJob.snapshotMap(), nil
	case "GET updates":
		return s.handleUpdatesGet()
	case "PUT global/config", "POST projects/pick", "POST projects/init", "POST store/install", "POST store/register", "POST store/remove", "POST store/sources/add", "POST store/sources/remove", "POST updates/all", "POST updates/apps", "POST updates/presets", "POST updates/upgrade", "POST updates/upgrade/start", "POST app/relaunch":
		b, err := decodeBody(r, true)
		if err != nil {
			return nil, err
		}
		switch key {
		case "PUT global/config":
			if rawCfg := mapOrNil(b["config"]); rawCfg == nil {
				return nil, core.NewConfigError("INVALID_ARGS", "missing config object")
			} else {
				saved, _, err := runtime.SaveHomeConfig(s.Env.HomeDir, rawCfg)
				return M{"ok": true, "config": saved}, err
			}
		case "POST projects/pick":
			if s.PickDirectory == nil {
				return nil, core.NewConfigError("UNSUPPORTED", "native folder picker requires the desktop app")
			}
			picked, err := s.PickDirectory(r.Context())
			if err != nil {
				return nil, err
			}
			trimmed := strings.TrimSpace(picked)
			return M{"ok": true, "cancelled": trimmed == "", "path": trimmed}, nil
		case "POST projects/init":
			res, err := runtime.InitProject(r.Context(), strF(b, "path"), runtime.InitProjectOptions{Env: &s.Env, HarnessSync: s.HarnessSync})
			if err != nil {
				return nil, err
			}
			return M{"ok": true, "project_root": res.ProjectRoot, "project_slug": res.ProjectSlug, "config_path": res.ConfigPath, "created": res.Created, "already_initialized": res.AlreadyInitialized}, nil
		case "POST store/install":
			kind := strings.ToLower(strF(b, "kind"))
			if kind == "" {
				kind = strings.ToLower(strF(b, "entity_type"))
			}
			if kind == "preset" {
				res, err := runtime.InstallPreset(s.Env.HomeDir, strF(b, "name"), runtime.InstallPresetOptions{SourceName: strF(b, "source"), CurrentVersion: s.Version, Net: s.Net})
				if err != nil {
					return nil, err
				}
				_, _ = syncG()
				if res.InstalledPresets == nil {
					res.InstalledPresets = []runtime.InstalledPresetInfo{}
				}
				if res.InstalledApps == nil {
					res.InstalledApps = []string{}
				}
				if res.SkippedIncompatible == nil {
					res.SkippedIncompatible = []runtime.IncompatibleApp{}
				}
				return M{
					"ok":                   true,
					"preset":               res.Preset,
					"installed_presets":    res.InstalledPresets,
					"installed_apps":       res.InstalledApps,
					"skipped_incompatible": res.SkippedIncompatible,
				}, nil
			}
			res, err := runtime.InstallApp(s.Env.HomeDir, strF(b, "name"), runtime.InstallAppOptions{SourceName: strF(b, "source"), Version: strF(b, "version"), Net: s.Net})
			return M{"ok": true, "app": res}, err
		case "POST store/register":
			force, _ := b["force"].(bool)
			res, err := runtime.RegisterLocalApp(s.Env.HomeDir, strF(b, "path"), runtime.RegisterLocalAppOptions{Name: strF(b, "name"), ConfirmOwner: true, Force: force})
			return M{"ok": true, "app": res}, err
		case "POST store/remove":
			kind := strings.ToLower(strF(b, "kind"))
			if kind == "" {
				kind = strings.ToLower(strF(b, "entity_type"))
			}
			if kind == "preset" {
				removed, err := runtime.RemovePreset(s.Env.HomeDir, strF(b, "name"))
				if err != nil {
					return nil, err
				}
				_, _ = syncG()
				return M{
					"ok":      true,
					"removed": removed,
				}, nil
			}
			an, err := runtime.PrecheckRemoveApp(s.Env.HomeDir, strF(b, "name"), true)
			if err != nil {
				return nil, err
			}
			cleanup := runtime.CleanupRemovedAppFromConfigs(r.Context(), s.Env, an, s.HarnessSync)
			removed, err := runtime.RemoveApp(s.Env.HomeDir, an, true)
			if err != nil {
				return nil, err
			}
			return M{
				"ok":               true,
				"removed":          removed,
				"cleaned_global":   cleanup.CleanedGlobal,
				"cleaned_projects": cleanup.CleanedProjects,
				"warnings":         cleanup.Warnings,
			}, nil
		case "POST store/sources/add":
			spec, err := runtime.AddSource(s.Env.HomeDir, strF(b, "url"), strF(b, "name"), strF(b, "ref"))
			return M{"ok": true, "source": spec}, err
		case "POST store/sources/remove":
			removed, err := runtime.RemoveSource(s.Env.HomeDir, strF(b, "name"))
			return M{"ok": true, "removed": removed}, err
		case "POST updates/all":
			res, err := runtime.Update(s.Env.HomeDir, runtime.UpdateOptions{CurrentVersion: s.Version, StateDir: s.Env.StateDir, Net: s.Net})
			if err != nil {
				return nil, err
			}
			_, _ = syncG()
			if res.UpdatedPresets == nil {
				res.UpdatedPresets = []runtime.InstalledPresetInfo{}
			}
			if res.ActivatedGlobalPresets == nil {
				res.ActivatedGlobalPresets = []string{}
			}
			if res.InstalledApps == nil {
				res.InstalledApps = []string{}
			}
			if res.UpdatedApps == nil {
				res.UpdatedApps = []map[string]any{}
			}
			if res.UnchangedApps == nil {
				res.UnchangedApps = []string{}
			}
			if res.SkippedLocal == nil {
				res.SkippedLocal = []string{}
			}
			if res.SkippedIncompatible == nil {
				res.SkippedIncompatible = []runtime.IncompatibleApp{}
			}
			return M{
				"ok":                       true,
				"updated_presets":          res.UpdatedPresets,
				"activated_global_presets": res.ActivatedGlobalPresets,
				"installed_apps":           res.InstalledApps,
				"updated_apps":             res.UpdatedApps,
				"unchanged_apps":           res.UnchangedApps,
				"skipped_local":            res.SkippedLocal,
				"skipped_incompatible":     res.SkippedIncompatible,
				"advice":                   res.Advice,
			}, nil
		case "POST updates/apps":
			res, err := runtime.UpdateApps(s.Env.HomeDir, runtime.UpdateAppsOptions{Name: strF(b, "name"), Net: s.Net})
			if err == nil {
				_, _ = syncG()
			}
			return M{"ok": true, "updated": res.Updated, "unchanged": res.Unchanged, "skipped_local": res.SkippedLocal}, err
		case "POST updates/presets":
			res, err := runtime.UpdatePresets(s.Env.HomeDir, runtime.UpdatePresetsOptions{Ref: strF(b, "ref"), SourceName: strF(b, "source"), Net: s.Net})
			if err == nil {
				_, _ = syncG()
			}
			return M{"ok": true, "updated": res.UpdatedPresets, "removed": res.RemovedPresets, "skipped_incompatible": res.SkippedIncompatible}, err
		case "POST updates/upgrade/start":
			return s.handleUpgradeStart(), nil
		case "POST app/relaunch":
			return s.handleAppRelaunch()
		default:
			res, err := runtime.Upgrade(s.Env.HomeDir, runtime.UpgradeOptions{CurrentVersion: s.Version, CoreReleaseURL: s.CoreReleaseURL, Net: s.Net, ReplaceFn: s.ReplaceFn})
			return M{"ok": res.OK, "current_version": res.CurrentVersion, "latest_version": res.LatestVersion, "platform": res.Platform, "upgraded_apps": res.UpgradedApps}, err
		}
	}
	if r.Method == http.MethodPost && strings.HasPrefix(p, "global/apps/") && strings.HasSuffix(p, "/toggle") {
		name := strings.TrimSuffix(strings.TrimPrefix(p, "global/apps/"), "/toggle")
		if !strings.Contains(name, "/") {
			return s.handleGlobalAppToggle(r, name)
		}
	}
	if r.Method == http.MethodPost && strings.HasPrefix(p, "global/apps/") && strings.HasSuffix(p, "/remove") {
		name := strings.TrimSuffix(strings.TrimPrefix(p, "global/apps/"), "/remove")
		if !strings.Contains(name, "/") {
			return s.handleGlobalAppRemove(r, name)
		}
	}
	if r.Method == http.MethodPost && strings.HasPrefix(p, "global/harnesses/") && strings.HasSuffix(p, "/install") {
		name := strings.TrimSuffix(strings.TrimPrefix(p, "global/harnesses/"), "/install")
		if name != "" && !strings.Contains(name, "/") {
			return s.handleGlobalHarnessInstall(r, name)
		}
	}
	if parts := strings.SplitN(strings.TrimPrefix(p, "apps/"), "/", 2); strings.HasPrefix(p, "apps/") && len(parts) == 2 && r.Method == http.MethodGet {
		switch parts[1] {
		case "docs":
			return s.handleAppDocs(parts[0])
		case "files":
			return s.handleAppFiles(r, parts[0])
		case "usage":
			return s.handleAppUsage(parts[0])
		}
	}
	if parts := strings.SplitN(strings.TrimPrefix(p, "projects/"), "/", 2); strings.HasPrefix(p, "projects/") && len(parts) == 2 {
		if _, err := runtime.SafeIdentifier(parts[0]); err != nil {
			return nil, err
		}
		projects, err := runtime.LoadKnownProjects(s.Env.StateDir)
		for _, kp := range projects {
			if kp.ProjectSlug == parts[0] {
				return s.handleProjRoute(r, kp, r.Method+" "+parts[1])
			}
		}
		return nil, errors.Join(err, core.NewConfigError("NOT_FOUND", "unknown project:"+parts[0]))
	}
	return nil, core.NewConfigError("NOT_FOUND", "unknown endpoint")
}
func (s *Server) handleProjRoute(r *http.Request, kp runtime.KnownProject, route string) (any, error) {
	lock, _ := runtime.ReadAppsLock(s.Env.HomeDir)
	switch route {
	case "GET config":
		raw, err := core.ReadConfigJSON(filepath.Join(kp.ProjectRoot, ".delivery-gate", "config.json"), "CONFIG_ERROR")
		if err != nil {
			return nil, err
		}
		cfg, cfgErr := core.LoadConfig(kp.ProjectRoot, s.parseOpts(lock))
		if cfgErr != nil {
			return M{"ok": true, "project": kp, "raw": raw, "resolved": nil, "provenance": nil, "config_error": cfgErr.Error()}, nil
		}
		return M{"ok": true, "project": kp, "raw": raw, "resolved": core.ConfigToDict(cfg), "provenance": M{"presets": cfg.Presets, "guidance_presets": cfg.GuidancePresets, "roles": core.EffectiveRolesDict(cfg), "path_rules": len(cfg.PathRules), "overrides": len(cfg.Overrides)}}, nil
	case "POST config/validate", "PUT config":
		write := route == "PUT config"
		body, err := decodeBody(r, write)
		if err != nil {
			return nil, err
		}
		rawCfg := mapOrNil(body["config"])
		if rawCfg == nil {
			return nil, core.NewConfigError("INVALID_ARGS", "missing config object")
		}
		cfg, err := core.ParseConfig(rawCfg, kp.ProjectRoot, s.parseOpts(lock))
		if write && err == nil {
			cfg, err = core.WriteConfig(kp.ProjectRoot, rawCfg, s.parseOpts(lock))
		}
		return M{"ok": true, "resolved": core.ConfigToDict(cfg)}, err
	case "GET inspector":
		envExists, envKeys, envErr := runtime.ListEnvFileKeys(filepath.Join(kp.ProjectRoot, ".delivery-gate", ".env"))
		envFile := M{"exists": envExists, "keys": envKeys}
		if envErr != nil {
			envFile["error"] = envErr.Error()
		}
		rawCfg, _ := core.ReadConfigJSON(filepath.Join(kp.ProjectRoot, ".delivery-gate", "config.json"), "CONFIG_ERROR")
		rawApps := mapOrNil(rawCfg["apps"])
		cfg, err := core.LoadConfig(kp.ProjectRoot, s.parseOpts(lock))
		if err != nil {
			return M{"ok": true, "project": kp, "config_error": err.Error(), "roles": M{}, "presets": []M{}, "apps": []M{}, "rules": []string{}, "skills": []string{}, "env_status": []runtime.EnvKeyStatus{}, "env_file": envFile}, nil
		}
		snap := s.snapshotFromLock(lock)
		lockApps, lockPresets := mapOrNil(lock["apps"]), mapOrNil(lock["presets"])
		presetsOut, presetApps := []M{}, map[string]bool{}
		for _, pr := range cfg.Presets {
			ref := pr.App + "/" + pr.Name
			lEnt := mapOrNil(lockPresets[ref])
			src, srcURL := strF(lEnt, "source"), strF(lEnt, "source_url")
			pEnt := M{"ref": ref, "app": pr.App, "name": pr.Name, "version": strF(lEnt, "version"), "source": src, "source_url": srcURL, "github_url": githubURLFromSource(srcURL, "presets", pr.Name)}
			var pPath string
			var pErr error
			if snap != nil {
				if vp, err := snap.VerifyPreset(pr.App, pr.Name, nil); err == nil {
					pPath = vp.Path
				} else {
					pErr = err
				}
			} else {
				pPath, pErr = runtime.VerifyInstalledPreset(s.Env.HomeDir, pr.App, pr.Name, lock, nil)
			}
			if pErr == nil && pPath != "" {
				if pDoc, dErr := core.ReadConfigJSON(pPath, "CONFIG_ERROR"); dErr == nil {
					pEnt["config"] = pDoc
					for appID := range mapOrNil(pDoc["apps"]) {
						presetApps[appID] = true
					}
				}
				if filepath.Base(pPath) == "preset.json" {
					if ag, _ := os.ReadFile(filepath.Join(filepath.Dir(pPath), "AGENTS.md")); len(ag) > 0 {
						pEnt["agents_md"] = string(ag)
					}
				}
			}
			presetsOut = append(presetsOut, pEnt)
		}
		slices.SortFunc(presetsOut, func(a, b M) int { return strings.Compare(strF(a, "ref"), strF(b, "ref")) })
		appsOut, rulesOut, skillsOut, envSt, seen := []M{}, []string{}, []string{}, []runtime.EnvKeyStatus{}, map[string]bool{}
		for _, b := range cfg.Apps {
			if seen[b.App] {
				continue
			}
			seen[b.App] = true
			var mf M
			var mErr error
			var appDir string
			if snap != nil {
				if va, vErr := snap.VerifyApp(b.App); vErr == nil {
					mf, appDir = va.Manifest, va.AppDir
				} else {
					mErr = vErr
					appDir, _ = snap.AppDir(b.App)
				}
			} else {
				mf, mErr = runtime.LoadVerifiedAppManifest(s.Env.HomeDir, b.App, lock)
			}
			provs, allow, pfxs := strSl(mf["provides"]), strSl(mf["env_allowlist"]), strSl(mf["env_prefixes"])
			var ag, sk, rm []byte
			if appDir != "" {
				ag, _ = os.ReadFile(filepath.Join(appDir, "AGENTS.md"))
				sk, _ = os.ReadFile(filepath.Join(appDir, "SKILL.md"))
				rm, _ = os.ReadFile(filepath.Join(appDir, "README.md"))
			}
			statuses, missingKeys, _ := runtime.InspectProjectAppEnv(kp.ProjectRoot, b.App, allow, pfxs, nil)
			if missingKeys == nil {
				missingKeys = []string{}
			}
			if b.Enabled {
				envSt = append(envSt, statuses...)
				if len(ag) > 0 {
					rulesOut = append(rulesOut, b.App)
				}
				if len(sk) > 0 || slices.Contains(provs, "skill") {
					skillsOut = append(skillsOut, b.App)
				}
			}
			rawEntry, direct := rawApps[b.App]
			if !direct && b.ID != "" {
				rawEntry, direct = rawApps[b.ID]
			}
			inPreset := presetApps[b.App] || (b.ID != "" && presetApps[b.ID])
			origin := "project"
			if !direct && (inPreset || len(cfg.Presets) > 0) {
				origin = "preset"
			}
			overridden := direct && inPreset
			lockEnt := mapOrNil(lockApps[b.App])
			src, srcURL := strF(lockEnt, "source"), strF(lockEnt, "source_url")
			ent := M{
				"name": b.App, "provides": provs, "version": strF(mf, "version"),
				"description": strF(mf, "description"), "source": src, "source_url": srcURL,
				"github_url": githubURLFromSource(srcURL, "apps", b.App),
				"enabled":    b.Enabled, "overridden": overridden, "origin": origin,
				"config": core.AppBindingToDict(b),
				"readme": string(rm), "agents_md": string(ag), "skill_md": string(sk),
				"has_agents_md": len(ag) > 0, "has_skill_md": len(sk) > 0,
				"env_allowlist": allow, "env_prefixes": pfxs, "missing_env_keys": missingKeys,
			}
			if rawMap := mapOrNil(rawEntry); len(rawMap) > 0 {
				ent["raw_config"] = rawMap
			}
			if mErr != nil {
				ent["error"] = mErr.Error()
			}
			appsOut = append(appsOut, ent)
		}
		slices.SortFunc(appsOut, func(a, b M) int { return strings.Compare(strF(a, "name"), strF(b, "name")) })
		slices.Sort(rulesOut)
		slices.Sort(skillsOut)
		sortEnvKeyStatuses(envSt)
		return M{"ok": true, "project": kp, "roles": core.EffectiveRolesDict(cfg), "presets": presetsOut, "apps": appsOut, "rules": rulesOut, "skills": skillsOut, "env_status": envSt, "env_file": envFile}, nil
	case "POST apps/add":
		body, err := decodeBody(r, true)
		if err != nil {
			return nil, err
		}
		name, kind := strF(body, "name"), strings.ToLower(strF(body, "kind"))
		if kind == "" {
			kind = "app"
		}
		if name == "" {
			return nil, core.NewConfigError("INVALID_ARGS", "missing name")
		}
		if kind != "app" && kind != "preset" {
			return nil, core.NewConfigError("INVALID_ARGS", "invalid kind: "+kind)
		}
		if kind == "app" {
			if _, err := runtime.SafeIdentifier(name); err != nil {
				return nil, core.NewConfigError("INVALID_ARGS", "invalid app name")
			}
		}
		rawCfg, err := core.ReadConfigJSON(filepath.Join(kp.ProjectRoot, ".delivery-gate", "config.json"), "CONFIG_ERROR")
		if err != nil {
			return nil, err
		}
		if kind == "preset" {
			presets, _ := rawCfg["presets"].([]any)
			exists := false
			for _, it := range presets {
				if ps, ok := it.(string); ok && strings.TrimSpace(ps) == name {
					exists = true
					break
				}
				if pm := mapOrNil(it); pm != nil && strF(pm, "app")+"/"+strF(pm, "name") == name {
					exists = true
					break
				}
			}
			if !exists {
				presets = append(presets, name)
			}
			rawCfg["presets"] = presets
		} else {
			apps := mapOrNil(rawCfg["apps"])
			if apps == nil {
				apps = M{}
				rawCfg["apps"] = apps
			}
			ent := mapOrNil(apps[name])
			if ent == nil {
				ent = M{}
			}
			ent["enabled"] = true
			apps[name] = ent
		}
		cfg, err := core.ParseConfig(rawCfg, kp.ProjectRoot, s.parseOpts(lock))
		if err != nil {
			return nil, err
		}
		cfg, err = core.WriteConfig(kp.ProjectRoot, rawCfg, s.parseOpts(lock))
		return M{"ok": true, "resolved": core.ConfigToDict(cfg)}, err
	case "GET env":
		return s.handleProjectEnvGet(kp, lock)
	case "PUT env":
		return s.handleProjectEnvPut(r, kp, lock)
	case "POST rules-sync":
		return runtime.SyncProjectRules(r.Context(), kp.ProjectRoot, runtime.SyncRulesOptions{Env: &s.Env, HarnessSync: s.HarnessSync})
	case "POST remove":
		body, err := decodeBody(r, true)
		if err != nil {
			return nil, err
		}
		deleted := false
		if delCfg, _ := body["delete_config"].(bool); delCfg {
			dgDir := filepath.Join(kp.ProjectRoot, ".delivery-gate")
			if core.IsPathLink(dgDir) {
				return nil, core.NewConfigError("TAMPER_DETECTED", "symlinked .delivery-gate directory refused")
			}
			if err := os.RemoveAll(dgDir); err != nil {
				return nil, core.NewConfigError("BLOCKED_INFRA", "remove .delivery-gate failed: "+err.Error())
			}
			deleted = true
		}
		if _, _, err := runtime.RemoveKnownProject(s.Env.StateDir, kp.ProjectSlug); err != nil {
			return nil, err
		}
		return M{"ok": true, "removed": kp.ProjectSlug, "project_root": kp.ProjectRoot, "deleted_config": deleted}, nil
	}
	if strings.HasPrefix(route, "POST apps/") && strings.HasSuffix(route, "/toggle") {
		name := strings.TrimSuffix(strings.TrimPrefix(route, "POST apps/"), "/toggle")
		if !strings.Contains(name, "/") {
			return s.handleProjAppToggle(r, kp, lock, name)
		}
	}
	if strings.HasPrefix(route, "POST apps/") && strings.HasSuffix(route, "/remove") {
		name := strings.TrimSuffix(strings.TrimPrefix(route, "POST apps/"), "/remove")
		if !strings.Contains(name, "/") {
			return s.handleProjAppRemove(r, kp, lock, name)
		}
	}
	return nil, core.NewConfigError("NOT_FOUND", "unknown project endpoint")
}

func buildGlobalGuardEntry(name string, enabled bool, mf M) M {
	gd := mapOrNil(mf["guard"])
	req, _ := mf["required"].(bool)
	def, _ := mf["default"].(bool)
	barriers := strSl(gd["barriers"])
	isSystem := req || slices.Contains(barriers, "engine_perimeter")
	return M{
		"app":       name,
		"enabled":   enabled,
		"layer":     "A+B",
		"ask_rules": gd["ask_rules"],
		"triggers":  gd["triggers"],
		"barriers":  barriers,
		"required":  req,
		"default":   def,
		"is_system": isSystem,
	}
}

func (s *Server) handleGlobalAppToggle(r *http.Request, name string) (any, error) {
	if _, err := runtime.SafeIdentifier(name); err != nil {
		return nil, core.NewConfigError("INVALID_ARGS", "invalid app name")
	}
	body, err := decodeBody(r, true)
	if err != nil {
		return nil, err
	}
	enabled, ok := body["enabled"].(bool)
	if !ok {
		return nil, core.NewConfigError("INVALID_ARGS", "enabled boolean required")
	}
	cfgPath := filepath.Join(s.Env.HomeDir, "config.json")
	var rawCfg M
	if _, statErr := os.Stat(cfgPath); errors.Is(statErr, os.ErrNotExist) {
		rawCfg = M{"version": core.ConfigVersion}
	} else {
		rawCfg, err = core.ReadConfigJSON(cfgPath, "CONFIG_ERROR")
		if err != nil {
			return nil, err
		}
	}
	if rawCfg["version"] == nil {
		rawCfg["version"] = core.ConfigVersion
	}
	apps := mapOrNil(rawCfg["apps"])
	if apps == nil {
		apps = M{}
		rawCfg["apps"] = apps
	}
	ent := mapOrNil(apps[name])
	if ent == nil {
		ent = M{}
	}
	ent["enabled"] = enabled
	apps[name] = ent
	saved, _, err := runtime.SaveHomeConfig(s.Env.HomeDir, rawCfg)
	if err != nil {
		return nil, err
	}
	_, _ = runtime.SyncGlobalRules(r.Context(), runtime.SyncRulesOptions{Env: &s.Env, HarnessSync: s.HarnessSync})
	missingKeys, warnings := []string{}, []string{}
	if enabled {
		lock, _ := runtime.ReadAppsLock(s.Env.HomeDir)
		missingKeys, warnings = s.toggleEnvWarnings(name, "", lock, true)
	}
	return M{"ok": true, "app": name, "enabled": enabled, "config": saved, "missing_env_keys": missingKeys, "warnings": warnings}, nil
}

func (s *Server) handleGlobalAppRemove(r *http.Request, name string) (any, error) {
	if _, err := runtime.SafeIdentifier(name); err != nil {
		return nil, core.NewConfigError("INVALID_ARGS", "invalid app name")
	}
	if _, err := decodeBody(r, true); err != nil {
		return nil, err
	}
	cfgPath := filepath.Join(s.Env.HomeDir, "config.json")
	var rawCfg M
	var err error
	if _, statErr := os.Stat(cfgPath); errors.Is(statErr, os.ErrNotExist) {
		rawCfg = M{"version": core.ConfigVersion}
	} else {
		rawCfg, err = core.ReadConfigJSON(cfgPath, "CONFIG_ERROR")
		if err != nil {
			return nil, err
		}
	}
	if rawCfg["version"] == nil {
		rawCfg["version"] = core.ConfigVersion
	}
	if apps := mapOrNil(rawCfg["apps"]); apps != nil {
		for id, v := range apps {
			if id == name || strF(mapOrNil(v), "app") == name {
				delete(apps, id)
			}
		}
	}
	lock, _ := runtime.ReadAppsLock(s.Env.HomeDir)
	disabledFromPreset := false
	if curCfg, parseErr := core.ParseGlobalConfig(rawCfg, s.parseOpts(lock)); parseErr == nil {
		for _, b := range curCfg.Apps {
			if !b.Enabled || (b.App != name && b.ID != name) {
				continue
			}
			apps := mapOrNil(rawCfg["apps"])
			if apps == nil {
				apps = M{}
				rawCfg["apps"] = apps
			}
			id := b.ID
			if id == "" {
				id = b.App
			}
			apps[id] = M{"enabled": false}
			disabledFromPreset = true
		}
	}
	saved, _, err := runtime.SaveHomeConfig(s.Env.HomeDir, rawCfg)
	if err != nil {
		return nil, err
	}
	_, _ = runtime.SyncGlobalRules(r.Context(), runtime.SyncRulesOptions{Env: &s.Env, HarnessSync: s.HarnessSync})
	return M{"ok": true, "app": name, "disabled_from_preset": disabledFromPreset, "config": saved}, nil
}

func (s *Server) handleProjAppRemove(r *http.Request, kp runtime.KnownProject, lock M, name string) (any, error) {
	if _, err := runtime.SafeIdentifier(name); err != nil {
		return nil, core.NewConfigError("INVALID_ARGS", "invalid app name")
	}
	if _, err := decodeBody(r, true); err != nil {
		return nil, err
	}
	rawCfg, err := core.ReadConfigJSON(filepath.Join(kp.ProjectRoot, ".delivery-gate", "config.json"), "CONFIG_ERROR")
	if err != nil {
		return nil, err
	}
	if apps := mapOrNil(rawCfg["apps"]); apps != nil {
		for id, v := range apps {
			if id == name || strF(mapOrNil(v), "app") == name {
				delete(apps, id)
			}
		}
	}
	disabledFromPreset := false
	if curCfg, parseErr := core.ParseConfig(rawCfg, kp.ProjectRoot, s.parseOpts(lock)); parseErr == nil {
		for _, b := range curCfg.Apps {
			if !b.Enabled || (b.App != name && b.ID != name) {
				continue
			}
			apps := mapOrNil(rawCfg["apps"])
			if apps == nil {
				apps = M{}
				rawCfg["apps"] = apps
			}
			id := b.ID
			if id == "" {
				id = b.App
			}
			apps[id] = M{"enabled": false}
			disabledFromPreset = true
		}
	}
	cfg, err := core.WriteConfig(kp.ProjectRoot, rawCfg, s.parseOpts(lock))
	if err != nil {
		return nil, err
	}
	return M{"ok": true, "app": name, "disabled_from_preset": disabledFromPreset, "resolved": core.ConfigToDict(cfg)}, nil
}

// handleProjAppToggle toggles a project app by resolving aliased preset instance IDs and cleaning stale phantom entries.
func (s *Server) handleProjAppToggle(r *http.Request, kp runtime.KnownProject, lock M, name string) (any, error) {
	if _, err := runtime.SafeIdentifier(name); err != nil {
		return nil, core.NewConfigError("INVALID_ARGS", "invalid app name")
	}
	body, err := decodeBody(r, true)
	if err != nil {
		return nil, err
	}
	enabled, ok := body["enabled"].(bool)
	if !ok {
		return nil, core.NewConfigError("INVALID_ARGS", "enabled boolean required")
	}
	rawCfg, err := core.ReadConfigJSON(filepath.Join(kp.ProjectRoot, ".delivery-gate", "config.json"), "CONFIG_ERROR")
	if err != nil {
		return nil, err
	}
	curCfg, parseErr := core.ParseConfig(rawCfg, kp.ProjectRoot, s.parseOpts(lock))
	apps := mapOrNil(rawCfg["apps"])
	if apps == nil {
		apps = M{}
		rawCfg["apps"] = apps
	}
	var aliasedIDs []string
	hasDirect := false
	if parseErr == nil {
		for _, b := range curCfg.Apps {
			if b.ID != name && b.App != name {
				continue
			}
			if b.ID != "" && b.ID != name {
				if !slices.Contains(aliasedIDs, b.ID) {
					aliasedIDs = append(aliasedIDs, b.ID)
				}
			} else {
				hasDirect = true
			}
		}
	}
	setEnabled := func(id string) {
		ent := mapOrNil(apps[id])
		if ent == nil {
			ent = M{}
		}
		ent["enabled"] = enabled
		apps[id] = ent
	}
	if len(aliasedIDs) > 0 {
		isPhantom := false
		if rawEnt := mapOrNil(apps[name]); rawEnt != nil {
			if _, hasEnabled := rawEnt["enabled"]; len(rawEnt) == 1 && hasEnabled {
				delete(apps, name)
				isPhantom = true
			}
		}
		for _, id := range aliasedIDs {
			setEnabled(id)
		}
		if hasDirect && !isPhantom {
			setEnabled(name)
		}
	} else {
		setEnabled(name)
	}
	cfg, err := core.ParseConfig(rawCfg, kp.ProjectRoot, s.parseOpts(lock))
	if err != nil {
		return nil, err
	}
	cfg, err = core.WriteConfig(kp.ProjectRoot, rawCfg, s.parseOpts(lock))
	if err != nil {
		return nil, err
	}
	missingKeys, warnings := []string{}, []string{}
	if enabled {
		missingKeys, warnings = s.toggleEnvWarnings(name, kp.ProjectRoot, lock, false)
	}
	return M{"ok": true, "app": name, "enabled": enabled, "resolved": core.ConfigToDict(cfg), "missing_env_keys": missingKeys, "warnings": warnings}, nil
}

func (s *Server) handleGlobalGet() (any, error) {
	lock, _ := runtime.ReadAppsLock(s.Env.HomeDir)
	homeCfg, cfg, cfgErr := s.resolveGlobalConfig(lock)
	skills, guards, harnesses, appsOut := []string{}, []M{}, []M{}, []M{}
	guardByApp, appByName := map[string]M{}, map[string]M{}
	snap := s.snapshotFromLock(lock)
	lockApps := mapOrNil(lock["apps"])
	addAppMeta := func(name string, mf M, provs []string) {
		if _, exists := appByName[name]; exists {
			return
		}
		var appDir string
		if snap != nil {
			appDir, _ = snap.AppDir(name)
		}
		var hasRM, hasAG, hasSK bool
		if appDir != "" {
			hasRM = hasNonEmptyRegularFile(filepath.Join(appDir, "README.md"))
			hasAG = hasNonEmptyRegularFile(filepath.Join(appDir, "AGENTS.md"))
			hasSK = hasNonEmptyRegularFile(filepath.Join(appDir, "SKILL.md"))
		}
		lockEnt := mapOrNil(lockApps[name])
		src, srcURL := strF(lockEnt, "source"), strF(lockEnt, "source_url")
		allow, pfxs := strSl(mf["env_allowlist"]), strSl(mf["env_prefixes"])
		_, missingKeys, _ := runtime.InspectGlobalAppEnv(s.Env.HomeDir, name, allow, pfxs, nil)
		if missingKeys == nil {
			missingKeys = []string{}
		}
		appByName[name] = M{
			"name": name, "provides": provs, "version": strF(mf, "version"),
			"description": strF(mf, "description"), "source": src, "source_url": srcURL,
			"github_url": githubURLFromSource(srcURL, "apps", name),
			"has_readme": hasRM, "has_agents_md": hasAG, "has_skill_md": hasSK,
			"env_allowlist": allow, "env_prefixes": pfxs, "missing_env_keys": missingKeys,
		}
	}
	for _, b := range cfg.Apps {
		if lock == nil {
			continue
		}
		mf, err := s.loadVerifiedManifest(b.App, lock)
		if err != nil {
			continue
		}
		provs := strSl(mf["provides"])
		if slices.Contains(provs, "guard") {
			guardByApp[b.App] = buildGlobalGuardEntry(b.App, b.Enabled, mf)
			addAppMeta(b.App, mf, provs)
		}
		if !b.Enabled {
			continue
		}
		addAppMeta(b.App, mf, provs)
		if slices.Contains(provs, "skill") && !slices.Contains(skills, b.App) {
			skills = append(skills, b.App)
		}
	}
	for name := range lockApps {
		mf, err := s.loadVerifiedManifest(name, lock)
		if err != nil {
			continue
		}
		provs := strSl(mf["provides"])
		if slices.Contains(provs, "harness") {
			harnesses = append(harnesses, M{"app": name, "global_rules_sync": slices.Contains(strSl(mf["capabilities"]), "global_rules_sync")})
			addAppMeta(name, mf, provs)
		}
		if slices.Contains(provs, "guard") && slices.Contains(strSl(mf["scopes"]), "global") {
			if _, exists := guardByApp[name]; !exists {
				guardByApp[name] = buildGlobalGuardEntry(name, false, mf)
			}
			addAppMeta(name, mf, provs)
		}
	}
	globalUsed, projUsed := s.appUsageIndex(lock, &homeCfg, &cfg)
	installedList, _ := runtime.ListApps(s.Env.HomeDir)
	installedOut := make([]M, 0, len(installedList))
	for _, a := range installedList {
		mf, _ := s.loadVerifiedManifest(a.Name, lock)
		provs := strSl(mf["provides"])
		if len(provs) == 0 && a.Kind != "" {
			provs = []string{a.Kind}
		}
		addAppMeta(a.Name, mf, provs)
		usedSlugs := make([]string, 0, len(projUsed[a.Name]))
		for _, pu := range projUsed[a.Name] {
			if sl := strF(pu, "project_slug"); sl != "" {
				usedSlugs = append(usedSlugs, sl)
			}
		}
		slices.Sort(usedSlugs)
		kind := a.Kind
		if kind == "" && len(provs) > 0 {
			kind = provs[0]
		}
		installedOut = append(installedOut, M{
			"name": a.Name, "version": a.Version, "source": a.Source, "kind": kind,
			"description":    strF(mf, "description"),
			"github_url":     githubURLFromSource(a.SourceURL, "apps", a.Name),
			"used_in_global": globalUsed[a.Name], "used_in_projects": usedSlugs,
		})
	}
	slices.SortFunc(installedOut, func(a, b M) int { return strings.Compare(strF(a, "name"), strF(b, "name")) })
	appNames := make([]string, 0, len(appByName))
	for name := range appByName {
		appNames = append(appNames, name)
	}
	slices.Sort(appNames)
	for _, name := range appNames {
		appsOut = append(appsOut, appByName[name])
	}
	slices.Sort(skills)
	guardNames := make([]string, 0, len(guardByApp))
	for name := range guardByApp {
		guardNames = append(guardNames, name)
	}
	slices.Sort(guardNames)
	for _, name := range guardNames {
		g := guardByApp[name]
		if am := appByName[name]; am != nil {
			g["env_allowlist"], g["env_prefixes"], g["missing_env_keys"] = am["env_allowlist"], am["env_prefixes"], am["missing_env_keys"]
		}
		guards = append(guards, g)
	}
	slices.SortFunc(harnesses, func(a, b M) int { return strings.Compare(strF(a, "app"), strF(b, "app")) })
	envFile := M{"exists": false, "keys": []string{}}
	if vErr := runtime.VerifyHomeEnv(s.Env.HomeDir); vErr != nil {
		envFile["error"] = vErr.Error()
	} else if ex, ks, lErr := runtime.ListEnvFileKeys(filepath.Join(s.Env.HomeDir, ".env")); lErr != nil {
		envFile["error"] = lErr.Error()
	} else {
		envFile["exists"] = ex
		envFile["keys"] = ks
	}
	envStatus, _ := s.collectAppEnvStatus(cfg, lock, "", true)
	if envStatus == nil {
		envStatus = []runtime.EnvKeyStatus{}
	}
	lockPresets := mapOrNil(lock["presets"])
	presetGlobalUsed, presetProjUsed := s.presetUsageIndex(lock)
	installedPresetsList, _ := runtime.ListPresets(s.Env.HomeDir)
	installedPresetsOut := make([]M, 0, len(installedPresetsList))
	for _, p := range installedPresetsList {
		lEnt := mapOrNil(lockPresets[p.Ref])
		srcURL := strF(lEnt, "source_url")
		shortName := p.Ref
		if _, after, ok := strings.Cut(p.Ref, "/"); ok {
			shortName = after
		}
		usedSlugs := presetProjUsed[p.Ref]
		if usedSlugs == nil {
			usedSlugs = []string{}
		}
		installedPresetsOut = append(installedPresetsOut, M{
			"ref": p.Ref, "version": p.Version, "source": p.Source,
			"github_url":       githubURLFromSource(srcURL, "presets", shortName),
			"used_in_global":   presetGlobalUsed[p.Ref],
			"used_in_projects": usedSlugs,
		})
	}
	slices.SortFunc(installedPresetsOut, func(a, b M) int { return strings.Compare(strF(a, "ref"), strF(b, "ref")) })
	resp := M{"ok": true, "config": homeCfg, "resolved": core.ConfigToDict(cfg), "presets": cfg.Presets, "apps": appsOut, "installed_apps": installedOut, "installed_presets": installedPresetsOut, "skills": skills, "guards": guards, "rules_sync": M{"harnesses": harnesses, "configured": homeCfg.Harnesses}, "doctor": runtime.Doctor(s.Env.HomeDir), "env_status": envStatus, "env_file": envFile}
	if cfgErr != nil {
		resp["config_error"] = cfgErr.Error()
	}
	return resp, nil
}
func (s *Server) handleStoreCatalog() (any, error) {
	srcSt, errs, appsOut, preOut, names := []M{}, []M{}, []M{}, []M{}, []string{"official"}
	sourceURLByName := map[string]string{}
	if offURL, err := runtime.ResolveOfficialIndexURL(s.Net.OfficialIndexURL, nil); err == nil {
		sourceURLByName["official"] = offURL
	}
	extraNames := []string{}
	for _, src := range func() []M { v, _ := runtime.ListSources(s.Env.HomeDir); return v }() {
		if n := strF(src, "name"); n != "" && n != "official" {
			extraNames = append(extraNames, n)
			sourceURLByName[n] = strF(src, "url")
		}
	}
	slices.Sort(extraNames)
	names = append(names, extraNames...)
	for _, src := range names {
		idx, err := runtime.LoadCatalogIndex(s.Env.HomeDir, src, s.Net)
		if err != nil {
			srcSt, errs = append(srcSt, M{"source": src, "ok": false, "error": err.Error()}), append(errs, M{"source": src, "error": err.Error()})
			continue
		}
		srcSt = append(srcSt, M{"source": src, "ok": true})
		srcURL := sourceURLByName[src]
		for k, v := range mapOrNil(idx["apps"]) {
			s.recordCatalogSHA(src, "apps", k, v)
			appsOut = append(appsOut, M{"name": k, "source": src, "github_url": githubURLFromSource(srcURL, "apps", k), "meta": v})
		}
		for k, v := range mapOrNil(idx["presets"]) {
			s.recordCatalogSHA(src, "presets", k, v)
			preOut = append(preOut, M{"ref": src + "/" + k, "source": src, "github_url": githubURLFromSource(srcURL, "presets", k), "meta": v})
		}
	}
	installedAppsList, _ := runtime.ListApps(s.Env.HomeDir)
	installedApps := make([]string, 0, len(installedAppsList))
	for _, a := range installedAppsList {
		installedApps = append(installedApps, a.Name)
		if a.Source == "local" {
			appsOut = append(appsOut, M{"name": a.Name, "source": "local", "version": a.Version, "kind": a.Kind})
		}
	}
	slices.Sort(installedApps)
	installedPresetsList, _ := runtime.ListPresets(s.Env.HomeDir)
	installedPresets := make([]string, 0, len(installedPresetsList))
	for _, p := range installedPresetsList {
		installedPresets = append(installedPresets, p.Ref)
		if p.Source == "local" {
			preOut = append(preOut, M{"ref": p.Ref, "source": "local", "version": p.Version})
		}
	}
	slices.Sort(installedPresets)
	slices.SortFunc(appsOut, func(a, b M) int {
		if c := strings.Compare(strF(a, "source"), strF(b, "source")); c != 0 {
			return c
		}
		return strings.Compare(strF(a, "name"), strF(b, "name"))
	})
	slices.SortFunc(preOut, func(a, b M) int {
		if c := strings.Compare(strF(a, "source"), strF(b, "source")); c != 0 {
			return c
		}
		return strings.Compare(strF(a, "ref"), strF(b, "ref"))
	})
	return M{"ok": true, "engine_version": s.Version, "sources": srcSt, "errors": errs, "apps": appsOut, "presets": preOut, "installed_apps": installedApps, "installed_presets": installedPresets}, nil
}

func (s *Server) appUsageIndex(lock M, homeCfgIn *runtime.HomeConfig, gCfgIn *core.ProjectConfig) (map[string]bool, map[string][]M) {
	known, _ := runtime.LoadKnownProjects(s.Env.StateDir)
	stamps := s.usageStamps(known)
	c := s.ensureCache()
	c.mu.Lock()
	if c.usage != nil && equalStamps(c.usage.stamps, stamps) {
		gu, pu := cloneBoolMap(c.usage.globalUsed), cloneProjUsage(c.usage.projUsed)
		c.mu.Unlock()
		return gu, pu
	}
	c.mu.Unlock()

	var homeCfg runtime.HomeConfig
	var gCfg core.ProjectConfig
	if homeCfgIn != nil && gCfgIn != nil {
		homeCfg, gCfg = *homeCfgIn, *gCfgIn
	} else {
		homeCfg, gCfg, _ = s.resolveGlobalConfig(lock)
	}
	globalUsed := map[string]bool{}
	for _, b := range gCfg.Apps {
		if !b.Enabled {
			continue
		}
		globalUsed[b.App] = true
	}
	for _, h := range homeCfg.Harnesses {
		if n := strings.TrimSpace(h); n != "" {
			globalUsed[n] = true
		}
	}
	projUsed := map[string][]M{}
	for _, kp := range known {
		rawCfg, _ := core.ReadConfigJSON(filepath.Join(kp.ProjectRoot, ".delivery-gate", "config.json"), "CONFIG_ERROR")
		rawApps := mapOrNil(rawCfg["apps"])
		cfg, err := core.LoadConfig(kp.ProjectRoot, s.parseOpts(lock))
		if err != nil {
			continue
		}
		seen := map[string]bool{}
		for _, b := range cfg.Apps {
			if !b.Enabled {
				continue
			}
			if seen[b.App] {
				continue
			}
			seen[b.App] = true
			_, direct := rawApps[b.App]
			if !direct && b.ID != "" {
				_, direct = rawApps[b.ID]
			}
			projUsed[b.App] = append(projUsed[b.App], M{
				"project_slug": kp.ProjectSlug,
				"project_root": kp.ProjectRoot,
				"via_preset":   !direct && len(cfg.Presets) > 0,
			})
		}
	}
	for k := range projUsed {
		slices.SortFunc(projUsed[k], func(a, b M) int {
			return strings.Compare(strF(a, "project_slug"), strF(b, "project_slug"))
		})
	}
	c.mu.Lock()
	c.usage = &usageCacheEntry{
		stamps:     stamps,
		globalUsed: cloneBoolMap(globalUsed),
		projUsed:   cloneProjUsage(projUsed),
	}
	c.mu.Unlock()
	return globalUsed, projUsed
}

func (s *Server) handleAppUsage(name string) (any, error) {
	if _, err := runtime.SafeIdentifier(name); err != nil {
		return nil, core.NewConfigError("INVALID_ARGS", "invalid app name")
	}
	snap, _ := runtime.ReadAppsLockSnapshot(s.Env.HomeDir)
	var lock M
	installed := false
	if snap != nil {
		lock = snap.RawClone()
		_, installed = snap.AppEntry(name)
	}
	globalUsed, projUsed := s.appUsageIndex(lock, nil, nil)
	projects := projUsed[name]
	if projects == nil {
		projects = []M{}
	}
	return M{"ok": true, "app": name, "installed": installed, "global": globalUsed[name], "projects": projects}, nil
}

func githubURLFromSource(sourceURL, kind, name string) string {
	u, err := url.Parse(strings.TrimSpace(sourceURL))
	if err != nil || u.Scheme != "https" || strings.TrimSpace(name) == "" {
		return ""
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	host := strings.ToLower(u.Hostname())
	switch host {
	case "raw.githubusercontent.com":
		if len(parts) >= 3 {
			return fmt.Sprintf("https://github.com/%s/%s/tree/%s/%s/%s", parts[0], parts[1], parts[2], kind, name)
		}
	case "github.com":
		if len(parts) >= 2 {
			repo, branch := strings.TrimSuffix(parts[1], ".git"), "main"
			if len(parts) >= 4 && (parts[2] == "tree" || parts[2] == "blob") {
				branch = parts[3]
			}
			return fmt.Sprintf("https://github.com/%s/%s/tree/%s/%s/%s", parts[0], repo, branch, kind, name)
		}
	}
	return ""
}

func isBinaryBytes(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	sample := data
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	return bytes.IndexByte(sample, 0) >= 0 || !utf8.Valid(data)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (s *Server) handleAppFiles(r *http.Request, name string) (any, error) {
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
	fi, err := os.Stat(appDir)
	if appDir == "" || err != nil || !fi.IsDir() || len(lockEnt) == 0 {
		return nil, core.NewConfigError("NOT_FOUND", "unknown app:"+name)
	}
	realRoot, err := filepath.EvalSymlinks(appDir)
	if err != nil {
		return nil, core.NewConfigError("NOT_FOUND", "unknown app:"+name)
	}
	src, srcURL := strF(lockEnt, "source"), strF(lockEnt, "source_url")
	ghURL := githubURLFromSource(srcURL, "apps", name)
	if rel := strings.TrimSpace(r.URL.Query().Get("path")); rel != "" {
		if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "\\") || filepath.IsAbs(rel) {
			return nil, core.NewConfigError("INVALID_ARGS", "invalid relative file path")
		}
		clean := path.Clean(strings.ReplaceAll(rel, "\\", "/"))
		if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
			return nil, core.NewConfigError("INVALID_ARGS", "path traversal is forbidden")
		}
		target := filepath.Join(appDir, filepath.FromSlash(clean))
		lstat, lErr := os.Lstat(target)
		if lErr != nil {
			if os.IsNotExist(lErr) {
				return nil, core.NewConfigError("NOT_FOUND", "file not found")
			}
			return nil, core.NewConfigError("INVALID_ARGS", "invalid file path")
		}
		if lstat.Mode()&os.ModeSymlink != 0 || lstat.IsDir() {
			return nil, core.NewConfigError("INVALID_ARGS", "symlinks and directories cannot be read")
		}
		realTarget, rErr := filepath.EvalSymlinks(target)
		if rErr != nil {
			return nil, core.NewConfigError("INVALID_ARGS", "invalid file path")
		}
		relCheck, relErr := filepath.Rel(realRoot, realTarget)
		if relErr != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) || filepath.IsAbs(relCheck) {
			return nil, core.NewConfigError("INVALID_ARGS", "path escapes app root")
		}
		if lstat.Size() > 2<<20 {
			return nil, core.NewConfigError("INVALID_ARGS", "file exceeds 2 MiB preview limit")
		}
		data, readErr := os.ReadFile(realTarget)
		if readErr != nil {
			return nil, readErr
		}
		if isBinaryBytes(data) {
			return nil, core.NewConfigError("INVALID_ARGS", "binary file cannot be previewed")
		}
		return M{
			"ok": true, "app": name, "path": clean, "size": lstat.Size(), "binary": false,
			"sha256": sha256Hex(data), "content": string(data),
			"source": src, "source_url": srcURL, "github_url": ghURL,
		}, nil
	}
	files := []M{}
	err = filepath.WalkDir(appDir, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		relPath, rErr := filepath.Rel(appDir, p)
		if rErr != nil {
			return nil
		}
		info, iErr := d.Info()
		if iErr != nil {
			return nil
		}
		data, rErr := os.ReadFile(p)
		if rErr != nil {
			return nil
		}
		files = append(files, M{
			"path": filepath.ToSlash(relPath), "size": info.Size(),
			"binary": isBinaryBytes(data), "sha256": sha256Hex(data),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(files, func(a, b M) int { return strings.Compare(strF(a, "path"), strF(b, "path")) })
	return M{"ok": true, "app": name, "source": src, "source_url": srcURL, "github_url": ghURL, "files": files}, nil
}

func presetRefFromAny(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		app, name := strF(x, "app"), strF(x, "name")
		if app != "" && name != "" {
			return app + "/" + name
		}
	}
	return ""
}

func (s *Server) sourceURLForName(src string) string {
	if src == "official" {
		if offURL, err := runtime.ResolveOfficialIndexURL(s.Net.OfficialIndexURL, nil); err == nil {
			return offURL
		}
		return ""
	}
	srcs, _ := runtime.ListSources(s.Env.HomeDir)
	for _, item := range srcs {
		if strF(item, "name") == src {
			return strF(item, "url")
		}
	}
	return ""
}

func (s *Server) presetUsageIndex(lock M) (map[string]bool, map[string][]string) {
	globalUsed := map[string]bool{}
	homeCfg, _, _ := runtime.ResolveGlobalConfig(s.Env.HomeDir, lock)
	for _, it := range homeCfg.Presets {
		if ref := presetRefFromAny(it); ref != "" {
			globalUsed[ref] = true
		}
	}
	projUsed := map[string][]string{}
	known, _ := runtime.LoadKnownProjects(s.Env.StateDir)
	for _, kp := range known {
		rawCfg, err := core.ReadConfigJSON(filepath.Join(kp.ProjectRoot, ".delivery-gate", "config.json"), "CONFIG_ERROR")
		if err != nil {
			continue
		}
		rawPresets, _ := rawCfg["presets"].([]any)
		seen := map[string]bool{}
		for _, it := range rawPresets {
			ref := presetRefFromAny(it)
			if ref == "" || seen[ref] {
				continue
			}
			seen[ref] = true
			projUsed[ref] = append(projUsed[ref], kp.ProjectSlug)
		}
	}
	for k := range projUsed {
		slices.Sort(projUsed[k])
	}
	return globalUsed, projUsed
}

func (s *Server) handlePresetInspect(r *http.Request) (any, error) {
	ref := strings.TrimSpace(r.URL.Query().Get("ref"))
	prov, name, ok := strings.Cut(ref, "/")
	if !ok || strings.Contains(name, "/") {
		return nil, core.NewConfigError("INVALID_ARGS", "ref must be <provider>/<name>")
	}
	if _, err := runtime.SafeIdentifier(prov); err != nil {
		return nil, core.NewConfigError("INVALID_ARGS", "invalid preset provider")
	}
	if _, err := runtime.SafeIdentifier(name); err != nil {
		return nil, core.NewConfigError("INVALID_ARGS", "invalid preset name")
	}
	src := strings.TrimSpace(r.URL.Query().Get("source"))
	if src == "" {
		src = prov
	}
	if _, err := runtime.SafeIdentifier(src); err != nil {
		return nil, core.NewConfigError("INVALID_ARGS", "invalid source")
	}
	snap, _ := runtime.ReadAppsLockSnapshot(s.Env.HomeDir)
	var lock M
	if snap != nil {
		lock = snap.RawClone()
	}
	lockPresets, lockApps := mapOrNil(lock["presets"]), mapOrNil(lock["apps"])
	installed, version, srcURL, readme, agentsMD := false, "", "", "", ""
	var presetDoc M
	var pPath string
	var pErr error
	if snap != nil {
		if vp, err := snap.VerifyPreset(prov, name, nil); err == nil {
			pPath = vp.Path
		} else {
			pErr = err
		}
	} else {
		pPath, pErr = runtime.VerifyInstalledPreset(s.Env.HomeDir, prov, name, lock, nil)
	}
	if pErr == nil && pPath != "" {
		doc, err := core.ReadConfigJSON(pPath, "CONFIG_ERROR")
		if err != nil {
			return nil, err
		}
		installed, presetDoc = true, doc
		lEnt := mapOrNil(lockPresets[ref])
		version = strF(lEnt, "version")
		if sName := strF(lEnt, "source"); sName != "" {
			src = sName
		}
		srcURL = strF(lEnt, "source_url")
		if filepath.Base(pPath) == "preset.json" {
			dir := filepath.Dir(pPath)
			if b, _ := os.ReadFile(filepath.Join(dir, "AGENTS.md")); len(b) > 0 {
				agentsMD = string(b)
			}
			if b, _ := os.ReadFile(filepath.Join(dir, "README.md")); len(b) > 0 {
				readme = string(b)
			}
		}
	} else {
		raw, err := runtime.ReadCatalogDoc(s.Env.HomeDir, src, "presets/"+name+"/preset.json", s.Net)
		if err != nil {
			raw, err = runtime.ReadCatalogDoc(s.Env.HomeDir, src, "presets/"+name+".json", s.Net)
		}
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &presetDoc); err != nil || presetDoc == nil {
			return nil, core.NewConfigError("CONFIG_ERROR", "invalid preset JSON")
		}
		if b, err := runtime.ReadCatalogDoc(s.Env.HomeDir, src, "presets/"+name+"/README.md", s.Net); err == nil {
			readme = string(b)
		}
		if b, err := runtime.ReadCatalogDoc(s.Env.HomeDir, src, "presets/"+name+"/AGENTS.md", s.Net); err == nil {
			agentsMD = string(b)
		}
		version = strF(presetDoc, "version")
	}
	if srcURL == "" {
		srcURL = s.sourceURLForName(src)
	}
	ghURL := githubURLFromSource(srcURL, "presets", name)
	nestedPresets := []string{}
	if rawPresets, ok := presetDoc["presets"].([]any); ok {
		for _, it := range rawPresets {
			if pr := presetRefFromAny(it); pr != "" {
				nestedPresets = append(nestedPresets, pr)
			}
		}
	}
	rawApps := mapOrNil(presetDoc["apps"])
	appNames := make([]string, 0, len(rawApps))
	for k := range rawApps {
		appNames = append(appNames, k)
	}
	slices.Sort(appNames)
	appsOut := make([]M, 0, len(appNames))
	for _, appName := range appNames {
		appCfg := mapOrNil(rawApps[appName])
		enabled := true
		if appCfg != nil {
			if ev, ok := appCfg["enabled"].(bool); ok {
				enabled = ev
			}
		}
		ent := M{"name": appName, "installed": false, "enabled": enabled, "config": appCfg}
		var mf M
		var appDir string
		var mErr error
		if snap != nil {
			if va, vErr := snap.VerifyApp(appName); vErr == nil {
				mf, appDir = va.Manifest, va.AppDir
			} else {
				mErr = vErr
			}
		} else {
			mf, mErr = runtime.LoadVerifiedAppManifest(s.Env.HomeDir, appName, lock)
		}
		if mErr == nil && appDir != "" {
			ag, _ := os.ReadFile(filepath.Join(appDir, "AGENTS.md"))
			sk, _ := os.ReadFile(filepath.Join(appDir, "SKILL.md"))
			rm, _ := os.ReadFile(filepath.Join(appDir, "README.md"))
			lockEnt := mapOrNil(lockApps[appName])
			aSrc, aSrcURL := strF(lockEnt, "source"), strF(lockEnt, "source_url")
			ent["installed"] = true
			ent["provides"] = strSl(mf["provides"])
			ent["version"] = strF(mf, "version")
			ent["description"] = strF(mf, "description")
			ent["source"] = aSrc
			ent["github_url"] = githubURLFromSource(aSrcURL, "apps", appName)
			ent["readme"] = string(rm)
			ent["agents_md"] = string(ag)
			ent["skill_md"] = string(sk)
		}
		appsOut = append(appsOut, ent)
	}
	globalUsed, projUsed := s.presetUsageIndex(lock)
	usedProjects := projUsed[ref]
	if usedProjects == nil {
		usedProjects = []string{}
	}
	return M{
		"ok": true, "ref": ref, "source": src, "version": version,
		"installed": installed, "github_url": ghURL, "config": presetDoc,
		"readme": readme, "agents_md": agentsMD, "presets": nestedPresets,
		"apps": appsOut, "used_in_global": globalUsed[ref], "used_in_projects": usedProjects,
	}, nil
}

func (s *Server) handleUpdatesGet() (any, error) {
	lock, _ := runtime.ReadAppsLock(s.Env.HomeDir)
	homeCfg, gCfg, _ := s.resolveGlobalConfig(lock)
	globalUsed, _ := s.appUsageIndex(lock, &homeCfg, &gCfg)
	presetGlobalUsed, _ := s.presetUsageIndex(lock)
	lockPresets := mapOrNil(lock["presets"])
	apps, _ := runtime.ListApps(s.Env.HomeDir)
	presets, _ := runtime.ListPresets(s.Env.HomeDir)

	loadedSources := map[string]bool{}
	catalogApps := map[string]M{}
	catalogPresets := map[string]M{}
	if !s.Net.Offline {
		sourcesToLoad := map[string]bool{"official": true}
		for _, a := range apps {
			if a.Source != "" && a.Source != "local" {
				sourcesToLoad[a.Source] = true
			}
		}
		for _, pr := range presets {
			if pr.Source != "" && pr.Source != "local" {
				sourcesToLoad[pr.Source] = true
			}
		}
		for srcName := range sourcesToLoad {
			idx, err := runtime.LoadCatalogIndex(s.Env.HomeDir, srcName, s.Net)
			if err != nil || idx == nil {
				continue
			}
			loadedSources[srcName] = true
			catalogApps[srcName] = mapOrNil(idx["apps"])
			catalogPresets[srcName] = mapOrNil(idx["presets"])
		}
	}

	appsOut, locOut, preOut := make([]M, 0, len(apps)), []M{}, make([]M, 0, len(presets))
	for _, a := range apps {
		ent := M{"name": a.Name, "version": a.Version, "source": a.Source, "source_url": a.SourceURL, "github_url": githubURLFromSource(a.SourceURL, "apps", a.Name), "kind": a.Kind, "platform": a.Platform, "installed_at": a.InstalledAt, "used_in_global": globalUsed[a.Name]}
		if a.Source != "local" && loadedSources[a.Source] {
			if meta := mapOrNil(catalogApps[a.Source][a.Name]); meta != nil {
				latest := strF(meta, "version")
				ent["latest_version"] = latest
				ent["update_available"] = runtime.IsNewerVersion(latest, a.Version)
				ent["removed_from_source"] = false
			} else {
				ent["update_available"] = false
				ent["removed_from_source"] = true
			}
		}
		appsOut = append(appsOut, ent)
		if a.Source == "local" {
			locOut = append(locOut, ent)
		}
	}
	for _, pr := range presets {
		lEnt := mapOrNil(lockPresets[pr.Ref])
		srcURL := strF(lEnt, "source_url")
		shortName := pr.Ref
		if _, after, ok := strings.Cut(pr.Ref, "/"); ok {
			shortName = after
		}
		ent := M{"ref": pr.Ref, "version": pr.Version, "source": pr.Source, "source_url": srcURL, "github_url": githubURLFromSource(srcURL, "presets", shortName), "path": pr.Path, "installed_at": pr.InstalledAt, "used_in_global": presetGlobalUsed[pr.Ref], "preset_type": pr.PresetType, "folder": pr.Folder}
		if pr.Source != "local" && loadedSources[pr.Source] {
			if meta := mapOrNil(catalogPresets[pr.Source][shortName]); meta != nil {
				latest := strF(meta, "version")
				ent["latest_version"] = latest
				ent["update_available"] = runtime.IsNewerVersion(latest, pr.Version)
				ent["removed_from_source"] = false
			} else {
				ent["update_available"] = false
				ent["removed_from_source"] = true
			}
		}
		preOut = append(preOut, ent)
	}

	pendingDefaultGlobal := []string{}
	if loadedSources["official"] {
		activeGlobal := map[string]bool{}
		for _, item := range homeCfg.Presets {
			switch v := item.(type) {
			case string:
				if s := strings.TrimSpace(v); s != "" {
					activeGlobal[s] = true
				}
			case map[string]any:
				if ref := strF(v, "ref"); ref != "" {
					activeGlobal[ref] = true
				} else if nm := strF(v, "name"); nm != "" {
					if app := strF(v, "app"); app != "" {
						activeGlobal[app+"/"+nm] = true
					} else if srcName := strF(v, "source"); srcName != "" {
						activeGlobal[srcName+"/"+nm] = true
					}
				}
			}
		}
		for k, raw := range catalogPresets["official"] {
			meta := mapOrNil(raw)
			if meta == nil {
				continue
			}
			if dg, _ := meta["default_global"].(bool); dg {
				ref := "official/" + k
				if !activeGlobal[ref] {
					pendingDefaultGlobal = append(pendingDefaultGlobal, ref)
				}
			}
		}
		slices.Sort(pendingDefaultGlobal)
	}

	resp := M{"ok": true, "apps": appsOut, "presets": preOut, "local_apps": locOut, "pending_default_global_presets": pendingDefaultGlobal, "doctor": runtime.Doctor(s.Env.HomeDir)}
	if up, err := runtime.Upgrade(s.Env.HomeDir, runtime.UpgradeOptions{CurrentVersion: s.Version, CoreReleaseURL: s.CoreReleaseURL, CheckOnly: true, Net: s.Net}); err != nil {
		resp["upgrade_error"] = err.Error()
	} else {
		resp["upgrade"] = M{"current_version": up.CurrentVersion, "latest_version": up.LatestVersion, "update_available": up.UpdateAvailable, "platform": up.Platform}
	}
	return resp, nil
}

func (s *Server) handleGlobalHarnessInstall(r *http.Request, name string) (any, error) {
	safeName, err := runtime.SafeIdentifier(name)
	if err != nil {
		return nil, err
	}
	b, err := decodeBody(r, true)
	if err != nil {
		return nil, err
	}
	elevate, _ := b["elevate_system_path"].(bool)
	lock, _ := runtime.ReadAppsLock(s.Env.HomeDir)
	_, gCfg, _ := s.resolveGlobalConfig(lock)
	var hOpts map[string]any
	for _, ab := range gCfg.Apps {
		if ab.App == safeName {
			hOpts = ab.Options
			break
		}
	}
	res, err := runtime.InstallGlobalHarness(r.Context(), s.Env.HomeDir, safeName, hOpts, elevate)
	if err != nil {
		return nil, err
	}
	return M{"ok": true, "harness": safeName, "result": res}, nil
}
