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
	ReplaceFn                      func(oldPath, newPath string) error
}

// Server serves the Control Plane API and embedded UI over loopback.
type Server struct {
	Options
	handler http.Handler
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
	s := &Server{Options: opts}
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
	return core.ParseOptions{
		AppManifestLoader: func(a string) (M, error) { return runtime.LoadVerifiedAppManifest(s.Env.HomeDir, a, lock) },
		PresetLoader: func(prov, name string) (M, error) {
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
		out := M{"ok": true, "api_version": 1, "version": s.Version, "home_dir": s.Env.HomeDir, "state_dir": s.Env.StateDir, "platform": runtime.CurrentPlatform("", "")}
		if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
			out["session_token"] = s.Options.Token
		}
		return out, nil
	case "GET projects":
		projs, err := runtime.LoadKnownProjects(s.Env.StateDir)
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
		src, rel := strings.TrimSpace(r.URL.Query().Get("source")), strings.TrimSpace(r.URL.Query().Get("path"))
		b, err := runtime.ReadCatalogDoc(s.Env.HomeDir, src, rel, s.Net)
		return M{"ok": true, "source": src, "path": rel, "content": string(b)}, err
	case "GET store/sources":
		srcs, err := runtime.ListSources(s.Env.HomeDir)
		return M{"ok": true, "sources": slices.Clone(srcs)}, err
	case "GET presets/inspect":
		return s.handlePresetInspect(r)
	case "GET updates":
		lock, _ := runtime.ReadAppsLock(s.Env.HomeDir)
		lockPresets := mapOrNil(lock["presets"])
		apps, _ := runtime.ListApps(s.Env.HomeDir)
		presets, _ := runtime.ListPresets(s.Env.HomeDir)
		appsOut, locOut, preOut := make([]M, 0, len(apps)), []M{}, make([]M, 0, len(presets))
		for _, a := range apps {
			ent := M{"name": a.Name, "version": a.Version, "source": a.Source, "source_url": a.SourceURL, "github_url": githubURLFromSource(a.SourceURL, "apps", a.Name), "kind": a.Kind, "platform": a.Platform, "installed_at": a.InstalledAt}
			appsOut = append(appsOut, ent)
			if a.Source == "local" {
				locOut = append(locOut, ent)
			}
		}
		for _, p := range presets {
			lEnt := mapOrNil(lockPresets[p.Ref])
			srcURL := strF(lEnt, "source_url")
			shortName := p.Ref
			if _, after, ok := strings.Cut(p.Ref, "/"); ok {
				shortName = after
			}
			preOut = append(preOut, M{"ref": p.Ref, "version": p.Version, "source": p.Source, "source_url": srcURL, "github_url": githubURLFromSource(srcURL, "presets", shortName), "path": p.Path, "installed_at": p.InstalledAt})
		}
		resp := M{"ok": true, "apps": appsOut, "presets": preOut, "local_apps": locOut}
		if up, err := runtime.Upgrade(s.Env.HomeDir, runtime.UpgradeOptions{CurrentVersion: s.Version, CoreReleaseURL: s.CoreReleaseURL, CheckOnly: true, Net: s.Net}); err != nil {
			resp["upgrade_error"] = err.Error()
		} else {
			resp["upgrade"] = M{"current_version": up.CurrentVersion, "latest_version": up.LatestVersion, "update_available": up.UpdateAvailable, "platform": up.Platform}
		}
		return resp, nil
	case "PUT global/config", "POST store/install", "POST store/register", "POST store/remove", "POST store/sources/add", "POST store/sources/remove", "POST updates/apps", "POST updates/presets", "POST updates/upgrade":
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
		case "POST store/install":
			res, err := runtime.InstallApp(s.Env.HomeDir, strF(b, "name"), runtime.InstallAppOptions{SourceName: strF(b, "source"), Version: strF(b, "version"), Net: s.Net})
			return M{"ok": true, "app": res}, err
		case "POST store/register":
			force, _ := b["force"].(bool)
			res, err := runtime.RegisterLocalApp(s.Env.HomeDir, strF(b, "path"), runtime.RegisterLocalAppOptions{Name: strF(b, "name"), ConfirmOwner: true, Force: force})
			return M{"ok": true, "app": res}, err
		case "POST store/remove":
			_, err := runtime.RemoveApp(s.Env.HomeDir, strF(b, "name"), true)
			return M{"ok": true, "removed": strF(b, "name")}, err
		case "POST store/sources/add":
			spec, err := runtime.AddSource(s.Env.HomeDir, strF(b, "url"), strF(b, "name"), strF(b, "ref"))
			return M{"ok": true, "source": spec}, err
		case "POST store/sources/remove":
			removed, err := runtime.RemoveSource(s.Env.HomeDir, strF(b, "name"))
			return M{"ok": true, "removed": removed}, err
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
			return M{"ok": true, "updated": res}, err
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
	if parts := strings.SplitN(strings.TrimPrefix(p, "apps/"), "/", 2); strings.HasPrefix(p, "apps/") && len(parts) == 2 && r.Method == http.MethodGet {
		switch parts[1] {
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
		lockApps, lockPresets := mapOrNil(lock["apps"]), mapOrNil(lock["presets"])
		presetsOut, presetApps := []M{}, map[string]bool{}
		for _, pr := range cfg.Presets {
			ref := pr.App + "/" + pr.Name
			lEnt := mapOrNil(lockPresets[ref])
			src, srcURL := strF(lEnt, "source"), strF(lEnt, "source_url")
			pEnt := M{"ref": ref, "app": pr.App, "name": pr.Name, "version": strF(lEnt, "version"), "source": src, "source_url": srcURL, "github_url": githubURLFromSource(srcURL, "presets", pr.Name)}
			if pPath, pErr := runtime.VerifyInstalledPreset(s.Env.HomeDir, pr.App, pr.Name, lock, nil); pErr == nil {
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
			mf, mErr := runtime.LoadVerifiedAppManifest(s.Env.HomeDir, b.App, lock)
			appDir, provs, allow, pfxs := filepath.Join(s.Env.HomeDir, "apps", b.App), strSl(mf["provides"]), strSl(mf["env_allowlist"]), strSl(mf["env_prefixes"])
			ag, _ := os.ReadFile(filepath.Join(appDir, "AGENTS.md"))
			sk, _ := os.ReadFile(filepath.Join(appDir, "SKILL.md"))
			rm, _ := os.ReadFile(filepath.Join(appDir, "README.md"))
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
	}
	if strings.HasPrefix(route, "POST apps/") && strings.HasSuffix(route, "/toggle") {
		name := strings.TrimSuffix(strings.TrimPrefix(route, "POST apps/"), "/toggle")
		if !strings.Contains(name, "/") {
			return s.handleProjAppToggle(r, kp, lock, name)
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
	homeCfg, cfg, cfgErr := runtime.ResolveGlobalConfig(s.Env.HomeDir, lock)
	skills, guards, harnesses, appsOut := []string{}, []M{}, []M{}, []M{}
	guardByApp, appByName := map[string]M{}, map[string]M{}
	lockApps := mapOrNil(lock["apps"])
	addAppMeta := func(name string, mf M, provs []string) {
		if _, exists := appByName[name]; exists {
			return
		}
		appDir := filepath.Join(s.Env.HomeDir, "apps", name)
		ag, _ := os.ReadFile(filepath.Join(appDir, "AGENTS.md"))
		sk, _ := os.ReadFile(filepath.Join(appDir, "SKILL.md"))
		rm, _ := os.ReadFile(filepath.Join(appDir, "README.md"))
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
			"readme":     string(rm), "agents_md": string(ag), "skill_md": string(sk),
			"has_agents_md": len(ag) > 0, "has_skill_md": len(sk) > 0,
			"env_allowlist": allow, "env_prefixes": pfxs, "missing_env_keys": missingKeys,
		}
	}
	for _, b := range cfg.Apps {
		if lock == nil {
			continue
		}
		mf, err := runtime.LoadVerifiedAppManifest(s.Env.HomeDir, b.App, lock)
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
		mf, err := runtime.LoadVerifiedAppManifest(s.Env.HomeDir, name, lock)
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
	globalUsed, projUsed := s.appUsageIndex(lock)
	installedList, _ := runtime.ListApps(s.Env.HomeDir)
	installedOut := make([]M, 0, len(installedList))
	for _, a := range installedList {
		mf, _ := runtime.LoadVerifiedAppManifest(s.Env.HomeDir, a.Name, lock)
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
	globalPresetUsed, projPresetUsed := s.presetUsageIndex(homeCfg)
	installedPresetsList, _ := runtime.ListPresets(s.Env.HomeDir)
	lockPresets := mapOrNil(lock["presets"])
	installedPresetsOut := make([]M, 0, len(installedPresetsList))
	for _, p := range installedPresetsList {
		lEnt := mapOrNil(lockPresets[p.Ref])
		srcURL := strF(lEnt, "source_url")
		shortName := p.Ref
		if _, after, ok := strings.Cut(p.Ref, "/"); ok {
			shortName = after
		}
		usedSlugs := projPresetUsed[p.Ref]
		if usedSlugs == nil {
			usedSlugs = []string{}
		}
		installedPresetsOut = append(installedPresetsOut, M{
			"ref": p.Ref, "version": p.Version, "source": p.Source,
			"github_url":       githubURLFromSource(srcURL, "presets", shortName),
			"used_in_global":   globalPresetUsed[p.Ref],
			"used_in_projects": usedSlugs,
		})
	}
	slices.SortFunc(installedPresetsOut, func(a, b M) int { return strings.Compare(strF(a, "ref"), strF(b, "ref")) })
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
	resp := M{"ok": true, "config": homeCfg, "resolved": core.ConfigToDict(cfg), "presets": cfg.Presets, "installed_presets": installedPresetsOut, "apps": appsOut, "installed_apps": installedOut, "skills": skills, "guards": guards, "rules_sync": M{"harnesses": harnesses, "configured": homeCfg.Harnesses}, "doctor": runtime.Doctor(s.Env.HomeDir), "env_status": envStatus, "env_file": envFile}
	if cfgErr != nil {
		resp["config_error"] = cfgErr.Error()
	}
	return resp, nil
}
func presetRefFromAny(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		for _, k := range []string{"ref", "app", "name"} {
			if s := strF(x, k); s != "" {
				return s
			}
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
	for _, ent := range srcs {
		if strF(ent, "name") == src {
			return strF(ent, "url")
		}
	}
	return ""
}

func (s *Server) presetUsageIndex(homeCfg runtime.HomeConfig) (map[string]bool, map[string][]string) {
	globalUsed := map[string]bool{}
	for _, p := range homeCfg.Presets {
		if ref := presetRefFromAny(p); ref != "" {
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
		for _, p := range rawPresets {
			ref := presetRefFromAny(p)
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
	if !ok || prov == "" || name == "" || strings.Contains(name, "/") {
		return nil, core.NewConfigError("INVALID_ARGS", "invalid preset ref")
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
		return nil, core.NewConfigError("INVALID_ARGS", "invalid preset source")
	}

	lock, _ := runtime.ReadAppsLock(s.Env.HomeDir)
	lockPresets := mapOrNil(lock["presets"])
	lockApps := mapOrNil(lock["apps"])
	homeCfg, gCfg, _ := runtime.ResolveGlobalConfig(s.Env.HomeDir, lock)

	var (
		installed   bool
		version     string
		srcURL      string
		readme      string
		agentsMD    string
		presetDoc   map[string]any
		catalogApps map[string]any
	)

	pPath, pErr := runtime.VerifyInstalledPreset(s.Env.HomeDir, prov, name, lock, nil)
	if pErr == nil {
		installed = true
		lEnt := mapOrNil(lockPresets[ref])
		version = strF(lEnt, "version")
		srcURL = strF(lEnt, "source_url")
		if s := strF(lEnt, "source"); s != "" {
			src = s
		}
		doc, err := core.ReadConfigJSON(pPath, "CONFIG_ERROR")
		if err != nil {
			return nil, err
		}
		presetDoc = doc
		if filepath.Base(pPath) == "preset.json" {
			pDir := filepath.Dir(pPath)
			if b, rErr := os.ReadFile(filepath.Join(pDir, "AGENTS.md")); rErr == nil {
				agentsMD = string(b)
			}
			if b, rErr := os.ReadFile(filepath.Join(pDir, "README.md")); rErr == nil {
				readme = string(b)
			}
		}
	} else {
		raw, err := runtime.ReadCatalogDoc(s.Env.HomeDir, src, "presets/"+name+"/preset.json", s.Net)
		if err != nil {
			raw, err = runtime.ReadCatalogDoc(s.Env.HomeDir, src, "presets/"+name+".json", s.Net)
			if err != nil {
				return nil, err
			}
		}
		if err := json.Unmarshal(raw, &presetDoc); err != nil {
			return nil, core.NewConfigError("CONFIG_ERROR", "invalid preset json: "+err.Error())
		}
		if b, rErr := runtime.ReadCatalogDoc(s.Env.HomeDir, src, "presets/"+name+"/README.md", s.Net); rErr == nil {
			readme = string(b)
		}
		if b, rErr := runtime.ReadCatalogDoc(s.Env.HomeDir, src, "presets/"+name+"/AGENTS.md", s.Net); rErr == nil {
			agentsMD = string(b)
		}
		srcURL = s.sourceURLForName(src)
	}

	if idx, err := runtime.LoadCatalogIndex(s.Env.HomeDir, src, s.Net); err == nil {
		catalogApps = mapOrNil(idx["apps"])
		if version == "" {
			pMeta := mapOrNil(mapOrNil(idx["presets"])[name])
			version = strF(pMeta, "version")
		}
	}
	if srcURL == "" {
		srcURL = s.sourceURLForName(src)
	}
	ghURL := githubURLFromSource(srcURL, "presets", name)

	nestedPresets := []M{}
	if rawNested, ok := presetDoc["presets"].([]any); ok {
		for _, item := range rawNested {
			cRef := presetRefFromAny(item)
			if cRef == "" {
				continue
			}
			cProv, cName, _ := strings.Cut(cRef, "/")
			cSrc := cProv
			cVer := ""
			cSrcURL := ""
			cInst := false
			if lEnt := mapOrNil(lockPresets[cRef]); lEnt != nil {
				cInst = true
				cVer = strF(lEnt, "version")
				cSrcURL = strF(lEnt, "source_url")
				if s := strF(lEnt, "source"); s != "" {
					cSrc = s
				}
			}
			if cSrcURL == "" && cSrc != "" {
				cSrcURL = s.sourceURLForName(cSrc)
			}
			nestedPresets = append(nestedPresets, M{
				"ref":        cRef,
				"source":     cSrc,
				"installed":  cInst,
				"version":    cVer,
				"github_url": githubURLFromSource(cSrcURL, "presets", cName),
			})
		}
	}

	enabledGlobal := map[string]bool{}
	for _, b := range gCfg.Apps {
		if b.Enabled {
			enabledGlobal[b.App] = true
		}
	}

	rawApps := mapOrNil(presetDoc["apps"])
	appNames := make([]string, 0, len(rawApps))
	for aName := range rawApps {
		appNames = append(appNames, aName)
	}
	slices.Sort(appNames)

	appsOut := make([]M, 0, len(appNames))
	for _, aName := range appNames {
		aCfg := rawApps[aName]
		lEnt := mapOrNil(lockApps[aName])
		isInst := lEnt != nil
		var (
			provs   []string
			aVer    string
			aDesc   string
			aSrc    string
			aSrcURL string
			aRM     string
			aAG     string
			aSK     string
		)
		if isInst {
			aSrc = strF(lEnt, "source")
			aSrcURL = strF(lEnt, "source_url")
			if mf, mErr := runtime.LoadVerifiedAppManifest(s.Env.HomeDir, aName, lock); mErr == nil {
				provs = strSl(mf["provides"])
				aVer = strF(mf, "version")
				aDesc = strF(mf, "description")
			}
			appDir := filepath.Join(s.Env.HomeDir, "apps", aName)
			if b, rErr := os.ReadFile(filepath.Join(appDir, "README.md")); rErr == nil {
				aRM = string(b)
			}
			if b, rErr := os.ReadFile(filepath.Join(appDir, "AGENTS.md")); rErr == nil {
				aAG = string(b)
			}
			if b, rErr := os.ReadFile(filepath.Join(appDir, "SKILL.md")); rErr == nil {
				aSK = string(b)
			}
		} else if meta := mapOrNil(catalogApps[aName]); meta != nil {
			aSrc = src
			aSrcURL = srcURL
			provs = strSl(meta["provides"])
			aVer = strF(meta, "version")
			aDesc = strF(meta, "summary")
			if aDesc == "" {
				aDesc = strF(meta, "description")
			}
		} else {
			aSrc = src
			aSrcURL = srcURL
		}
		if provs == nil {
			provs = []string{}
		}
		appsOut = append(appsOut, M{
			"name":        aName,
			"provides":    provs,
			"version":     aVer,
			"description": aDesc,
			"source":      aSrc,
			"github_url":  githubURLFromSource(aSrcURL, "apps", aName),
			"readme":      aRM,
			"agents_md":   aAG,
			"skill_md":    aSK,
			"installed":   isInst,
			"enabled":     enabledGlobal[aName],
			"config":      aCfg,
		})
	}

	globalPresetUsed, projPresetUsed := s.presetUsageIndex(homeCfg)
	usedProjects := projPresetUsed[ref]
	if usedProjects == nil {
		usedProjects = []string{}
	}

	return M{
		"ok":               true,
		"ref":              ref,
		"source":           src,
		"version":          version,
		"installed":        installed,
		"github_url":       ghURL,
		"config":           presetDoc,
		"readme":           readme,
		"agents_md":        agentsMD,
		"presets":          nestedPresets,
		"apps":             appsOut,
		"used_in_global":   globalPresetUsed[ref],
		"used_in_projects": usedProjects,
	}, nil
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
			appsOut = append(appsOut, M{"name": k, "source": src, "github_url": githubURLFromSource(srcURL, "apps", k), "meta": v})
		}
		for k, v := range mapOrNil(idx["presets"]) {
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
	return M{"ok": true, "sources": srcSt, "errors": errs, "apps": appsOut, "presets": preOut, "installed_apps": installedApps, "installed_presets": installedPresets}, nil
}

func (s *Server) appUsageIndex(lock M) (map[string]bool, map[string][]M) {
	globalUsed := map[string]bool{}
	homeCfg, gCfg, _ := runtime.ResolveGlobalConfig(s.Env.HomeDir, lock)
	for _, b := range gCfg.Apps {
		globalUsed[b.App] = true
	}
	for _, h := range homeCfg.Harnesses {
		if n := strings.TrimSpace(h); n != "" {
			globalUsed[n] = true
		}
	}
	projUsed := map[string][]M{}
	known, _ := runtime.LoadKnownProjects(s.Env.StateDir)
	for _, kp := range known {
		rawCfg, _ := core.ReadConfigJSON(filepath.Join(kp.ProjectRoot, ".delivery-gate", "config.json"), "CONFIG_ERROR")
		rawApps := mapOrNil(rawCfg["apps"])
		cfg, err := core.LoadConfig(kp.ProjectRoot, s.parseOpts(lock))
		if err != nil {
			continue
		}
		seen := map[string]bool{}
		for _, b := range cfg.Apps {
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
	return globalUsed, projUsed
}

func (s *Server) handleAppUsage(name string) (any, error) {
	if _, err := runtime.SafeIdentifier(name); err != nil {
		return nil, core.NewConfigError("INVALID_ARGS", "invalid app name")
	}
	lock, _ := runtime.ReadAppsLock(s.Env.HomeDir)
	_, inLock := mapOrNil(lock["apps"])[name]
	fi, statErr := os.Stat(filepath.Join(s.Env.HomeDir, "apps", name))
	installed := inLock || (statErr == nil && fi.IsDir())
	globalUsed, projUsed := s.appUsageIndex(lock)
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
	lock, _ := runtime.ReadAppsLock(s.Env.HomeDir)
	lockEnt := mapOrNil(mapOrNil(lock["apps"])[name])
	appDir := filepath.Join(s.Env.HomeDir, "apps", name)
	fi, err := os.Stat(appDir)
	if err != nil || !fi.IsDir() || len(lockEnt) == 0 {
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
