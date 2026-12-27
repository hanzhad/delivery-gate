package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultAppTimeout is the default timeout for api_version: 1 subprocess RPC calls.
	DefaultAppTimeout = 30 * time.Second
	// MaxStderrTailBytes caps retained and redacted subprocess stderr tails.
	MaxStderrTailBytes = 4096
	// DefaultMaxCallbacks caps host callbacks per RPC call.
	DefaultMaxCallbacks = 16
)

var (
	stderrBearerRe       = regexp.MustCompile(`(?i)\bBearer\s+([A-Za-z0-9._~+/=-]+)`)
	stderrSecretRe       = regexp.MustCompile(`(?i)\b[A-Z0-9_-]*(?:token|secret|api_key|password)\s*[:=]\s*['"]?[^\s'",;]+`)
	pythonExeRe          = regexp.MustCompile(`(?i)^python(?:3(?:\.\d+)?)?(?:\.exe)?$`)
	allowedHostCallbacks = map[string]bool{
		"host.forge_compare":              true,
		"host.forge_commit_tree":          true,
		"host.forge_merge_base":           true,
		"host.forge_assign":               true,
		"host.forge_ensure_remote_branch": true,
		"host.forge_compare_refs":         true,
		"host.forge_merge_branch":         true,
		"host.forge_create_pr":            true,
		"host.forge_delete_branch":        true,
		"host.workspace_compare":          true,
		"host.workspace_commit_log":       true,
	}
)

// AppHostError reports subprocess lifecycle, protocol, infrastructure, or app-returned errors.
type AppHostError struct {
	Code, Message, AppName string
	Err                    error
}

func (e *AppHostError) Error() string { return e.Message }
func (e *AppHostError) Unwrap() error { return e.Err }

// IsInfraError reports whether err represents an infrastructure or tamper error rather than an app verdict.
func IsInfraError(err error) bool {
	var he *AppHostError
	return errors.As(err, &he) && (he.Code == "BLOCKED_INFRA" || he.Code == "TAMPER_DETECTED")
}

func newAppHostError(msg, code, appName, source string, err error) *AppHostError {
	code = firstNonEmptyRT(code, "BLOCKED_INFRA")
	if (code == "TAMPER_DETECTED" || code == "BLOCKED_INFRA") && !strings.Contains(msg, "delivery-gate ") {
		hint := "Run 'delivery-gate setup'."
		if appName != "" {
			hint = RecoveryHintForApp(appName, source)
		}
		if !strings.HasSuffix(msg, hint) {
			msg += ". " + hint
		}
	}
	return &AppHostError{Code: code, Message: msg, AppName: appName, Err: err}
}

func wrapHostErr(err error, appName, source string) *AppHostError {
	var he *AppHostError
	var te *TrustError
	if errors.As(err, &he) {
		return he
	}
	if errors.As(err, &te) {
		return newAppHostError(te.Message, te.Code, appName, source, err)
	}
	return newAppHostError(err.Error(), "BLOCKED_INFRA", appName, source, err)
}
func trySend[T any](ch chan T, v T) {
	select {
	case ch <- v:
	default:
	}
}
func errFrame(id any, code, msg string) map[string]any {
	return map[string]any{"api_version": 1, "id": id, "ok": false, "error": map[string]any{"code": code, "message": msg}}
}

// RedactStderr redacts credentials from text and trims to the last MaxStderrTailBytes UTF-8 bytes.
func RedactStderr(text string) string {
	out := text
	for _, rx := range trustTokRes {
		out = rx.ReplaceAllString(out, "[REDACTED]")
	}
	out = stderrBearerRe.ReplaceAllStringFunc(out, func(m string) string {
		if p := stderrBearerRe.FindStringSubmatch(m); len(p) == 2 && strings.EqualFold(p[1], "bearer") {
			return m
		}
		return "[REDACTED]"
	})
	raw := []byte(stderrSecretRe.ReplaceAllString(out, "[REDACTED]"))
	if len(raw) > MaxStderrTailBytes {
		raw = raw[len(raw)-MaxStderrTailBytes:]
		for len(raw) > 0 && raw[0]&0xC0 == 0x80 {
			raw = raw[1:]
		}
	}
	return string(raw)
}

type (
	// CallbackHandler handles host callbacks initiated by an app subprocess during a Call.
	CallbackHandler func(ctx context.Context, method string, params map[string]any) (any, error)
	// CallOptions configures optional timeout and callback handling for AppProcess.Call.
	CallOptions struct {
		Timeout         time.Duration
		CallbackHandler CallbackHandler
		MaxCallbacks    int
	}
	// AppProcessConfig configures an api_version: 1 JSON-over-stdio subprocess.
	AppProcessConfig struct {
		AppName, Dir, AppKind string
		Command               []string
		ManifestCapabilities  []string
		Env                   map[string]string
		InitParams            map[string]any
		Timeout               time.Duration
	}
	rpcResponse struct {
		frame map[string]any
		err   error
	}
	callbackEvent struct {
		id     any
		method string
		params map[string]any
	}
	pendingCall struct {
		respCh  chan rpcResponse
		cbCh    chan callbackEvent
		handler CallbackHandler
	}
)

// AppProcess manages a persistent api_version: 1 JSON-over-stdio subprocess.
type AppProcess struct {
	appName, dir, appKind                           string
	cmdArgs, manifestCaps, effectiveCaps, capDrift  []string
	env                                             map[string]string
	initParams                                      map[string]any
	timeout                                         time.Duration
	lifecycleMu, initMu, stateMu, writeMu, stderrMu sync.Mutex
	cmd                                             *exec.Cmd
	stdin                                           io.WriteCloser
	waitDone                                        chan struct{}
	running                                         bool
	gen                                             uint64
	nextID                                          int
	pending                                         map[int]*pendingCall
	metadata                                        map[string]any
	stderrBuf                                       []byte
}

// NewAppProcess creates a lazy-starting AppProcess for the given configuration.
func NewAppProcess(cfg AppProcessConfig) *AppProcess {
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultAppTimeout
	}
	return &AppProcess{
		appName: cfg.AppName, dir: cfg.Dir, appKind: cfg.AppKind, cmdArgs: append([]string(nil), cfg.Command...),
		manifestCaps: append([]string(nil), cfg.ManifestCapabilities...),
		env: maps.Clone(cfg.Env), initParams: maps.Clone(cfg.InitParams), timeout: cfg.Timeout,
		pending: map[int]*pendingCall{}, metadata: map[string]any{},
	}
}

// Metadata returns a shallow copy of the metadata returned by the subprocess initialize handshake.
func (p *AppProcess) Metadata() map[string]any {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()
	return maps.Clone(p.metadata)
}

// EffectiveCapabilities returns the runtime-verified capabilities of the subprocess.
func (p *AppProcess) EffectiveCapabilities() []string {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()
	return append([]string(nil), p.effectiveCaps...)
}

// CapabilityDrift returns capabilities reported by initialize that are absent from the manifest.
func (p *AppProcess) CapabilityDrift() []string {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()
	return append([]string(nil), p.capDrift...)
}

// StderrTail returns the redacted last MaxStderrTailBytes of subprocess stderr output.
func (p *AppProcess) StderrTail() string {
	p.stderrMu.Lock()
	raw := string(p.stderrBuf)
	p.stderrMu.Unlock()
	return RedactStderr(raw)
}

func (p *AppProcess) matchCallbackOwnerLocked(cbParams, frame map[string]any) *pendingCall {
	for _, src := range []map[string]any{frame, cbParams} {
		if rawPID, ok := src["parent_id"]; ok {
			if pid, ok := asIntStrict(rawPID); ok && p.pending[pid] != nil && p.pending[pid].handler != nil {
				return p.pending[pid]
			}
			return nil
		}
	}
	var owner *pendingCall
	for _, st := range p.pending {
		if st.handler != nil {
			if owner != nil {
				return nil
			}
			owner = st
		}
	}
	return owner
}

func (p *AppProcess) writeFrame(gen uint64, payload map[string]any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return newAppHostError(fmt.Sprintf("marshal failed:%s:%v", p.appName, err), "BLOCKED_INFRA", p.appName, "", err)
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	p.stateMu.Lock()
	alive, stdin := p.running && p.gen == gen && p.stdin != nil, p.stdin
	p.stateMu.Unlock()
	if !alive {
		return newAppHostError(p.appName+" not running", "BLOCKED_INFRA", p.appName, "", nil)
	}
	if _, err := stdin.Write(append(raw, '\n')); err != nil {
		return newAppHostError(fmt.Sprintf("write failed:%s:%v", p.appName, err), "BLOCKED_INFRA", p.appName, "", err)
	}
	return nil
}

func (p *AppProcess) readLoop(gen uint64, stdout io.ReadCloser, stderrDone chan struct{}) {
	defer stdout.Close()
	reader := bufio.NewReader(stdout)
	for {
		line, err := reader.ReadString('\n')
		if err != nil && (len(line) == 0 || !errors.Is(err, io.EOF)) {
			select {
			case <-stderrDone:
			case <-time.After(50 * time.Millisecond):
			}
			_ = p.abortRPC(gen, "EOF:"+p.appName, "BLOCKED_INFRA")
			return
		}
		var resp map[string]any
		if jErr := json.Unmarshal([]byte(line), &resp); jErr != nil {
			_ = p.abortRPC(gen, fmt.Sprintf("bad JSON:%s:%v", p.appName, jErr), "BLOCKED_INFRA")
			return
		}
		ver, okVer := asIntStrict(resp["api_version"])
		_, hasMethod := resp["method"]
		cbID, hasID := resp["id"]
		if !okVer || ver != 1 || (hasMethod && !hasID) {
			_ = p.abortRPC(gen, "protocol error:"+p.appName, "BLOCKED_INFRA")
			return
		}
		if hasMethod {
			cbMethod := strVal(resp["method"])
			cbParams, _ := resp["params"].(map[string]any)
			p.stateMu.Lock()
			sameGen, owner := p.gen == gen, (*pendingCall)(nil)
			if sameGen {
				if owner = p.matchCallbackOwnerLocked(cbParams, resp); owner != nil {
					trySend(owner.cbCh, callbackEvent{id: cbID, method: cbMethod, params: cbParams})
				}
			}
			p.stateMu.Unlock()
			if !sameGen {
				return
			}
			if owner == nil {
				_ = p.writeFrame(gen, errFrame(cbID, "FORBIDDEN_CALLBACK", "forbidden:"+cbMethod))
			}
		} else {
			rid, okID := asIntStrict(resp["id"])
			p.stateMu.Lock()
			sameGen, target := p.gen == gen, p.pending[rid]
			if sameGen && errors.Is(err, io.EOF) {
				p.running = false
			}
			if sameGen && okID && target != nil {
				trySend(target.respCh, rpcResponse{frame: resp})
			}
			p.stateMu.Unlock()
			if !sameGen || !okID || target == nil {
				if sameGen {
					_ = p.abortRPC(gen, "protocol error:"+p.appName, "BLOCKED_INFRA")
				}
				return
			}
		}
		if errors.Is(err, io.EOF) {
			_ = p.abortRPC(gen, "EOF:"+p.appName, "BLOCKED_INFRA")
			return
		}
	}
}

func (p *AppProcess) abortRPC(expectedGen uint64, msg, code string) *AppHostError {
	if tail := strings.TrimSpace(p.StderrTail()); tail != "" {
		msg += " | stderr: " + tail
	}
	err := newAppHostError(msg, code, p.appName, "", nil)
	p.kill(expectedGen, true, err)
	return err
}
func (p *AppProcess) kill(expectedGen uint64, checkGen bool, failErr error) {
	p.lifecycleMu.Lock()
	defer p.lifecycleMu.Unlock()
	p.stateMu.Lock()
	if checkGen && p.gen != expectedGen {
		p.stateMu.Unlock()
		return
	}
	cmd, stdin, waitDone := p.cmd, p.stdin, p.waitDone
	p.cmd, p.stdin, p.waitDone, p.running = nil, nil, nil, false
	p.gen++
	if failErr == nil {
		failErr = newAppHostError(p.appName+" terminated", "BLOCKED_INFRA", p.appName, "", nil)
	}
	for _, st := range p.pending {
		trySend(st.respCh, rpcResponse{err: failErr})
	}
	p.pending = map[int]*pendingCall{}
	p.stateMu.Unlock()
	if stdin != nil {
		_ = stdin.Close()
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		select {
		case <-waitDone:
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func (p *AppProcess) ensureRunning(ctx context.Context, timeout time.Duration) (uint64, error) {
	p.initMu.Lock()
	defer p.initMu.Unlock()
	p.lifecycleMu.Lock()
	p.stateMu.Lock()
	alive, curGen := p.running && p.cmd != nil, p.gen
	p.stateMu.Unlock()
	if alive {
		p.lifecycleMu.Unlock()
		return curGen, nil
	}
	if len(p.cmdArgs) == 0 {
		p.lifecycleMu.Unlock()
		return 0, newAppHostError("missing command:"+p.appName, "BLOCKED_INFRA", p.appName, "", nil)
	}
	cmd := exec.Command(p.cmdArgs[0], p.cmdArgs[1:]...)
	configureSubprocess(cmd)
	cmd.Dir, cmd.Env = p.dir, EnvMapToSlice(p.env)
	stdin, e1 := cmd.StdinPipe()
	stdout, e2 := cmd.StdoutPipe()
	stderr, e3 := cmd.StderrPipe()
	err := errors.Join(e1, e2, e3)
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		p.lifecycleMu.Unlock()
		return 0, newAppHostError(fmt.Sprintf("spawn failed:%s:%v", p.appName, err), "BLOCKED_INFRA", p.appName, "", err)
	}
	p.stderrMu.Lock()
	p.stderrBuf = p.stderrBuf[:0]
	p.stderrMu.Unlock()
	waitDone, stderrDone := make(chan struct{}), make(chan struct{})
	p.stateMu.Lock()
	p.gen++
	gen := p.gen
	p.nextID, p.cmd, p.stdin, p.waitDone, p.running, p.metadata, p.pending = 1, cmd, stdin, waitDone, true, map[string]any{}, map[int]*pendingCall{}
	p.stateMu.Unlock()
	go func() {
		defer close(stderrDone)
		defer stderr.Close()
		for buf := make([]byte, 1024); ; {
			n, rErr := stderr.Read(buf)
			if n > 0 {
				p.stderrMu.Lock()
				p.stderrBuf = append(p.stderrBuf, buf[:n]...)
				if len(p.stderrBuf) > MaxStderrTailBytes {
					p.stderrBuf = append([]byte(nil), p.stderrBuf[len(p.stderrBuf)-MaxStderrTailBytes:]...)
				}
				p.stderrMu.Unlock()
			}
			if rErr != nil {
				return
			}
		}
	}()
	go p.readLoop(gen, stdout, stderrDone)
	go func() { _ = cmd.Wait(); close(waitDone) }()
	p.lifecycleMu.Unlock()
	res, err := p.rpc(ctx, gen, "initialize", p.initParams, CallOptions{Timeout: timeout})
	meta, ok := res.(map[string]any)
	if err != nil || !ok {
		if err == nil {
			err = newAppHostError("bad initialize:"+p.appName, "BLOCKED_INFRA", p.appName, "", nil)
		}
		p.kill(gen, true, err)
		return 0, err
	}
	effCaps, drift, capErr := p.verifyCapabilities(meta)
	if capErr != nil {
		p.kill(gen, true, capErr)
		return 0, capErr
	}
	p.stateMu.Lock()
	if p.gen == gen {
		p.metadata, p.effectiveCaps, p.capDrift = meta, effCaps, drift
	}
	p.stateMu.Unlock()
	return gen, nil
}

func (p *AppProcess) rpc(ctx context.Context, gen uint64, method string, params map[string]any, opts CallOptions) (any, error) {
	if opts.MaxCallbacks <= 0 {
		opts.MaxCallbacks = DefaultMaxCallbacks
	}
	if params == nil {
		params = map[string]any{}
	}
	callCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	call := &pendingCall{respCh: make(chan rpcResponse, 1), cbCh: make(chan callbackEvent, opts.MaxCallbacks+2), handler: opts.CallbackHandler}
	p.stateMu.Lock()
	if !p.running || p.gen != gen {
		p.stateMu.Unlock()
		return nil, newAppHostError(p.appName+" not running", "BLOCKED_INFRA", p.appName, "", nil)
	}
	rid := p.nextID
	p.nextID++
	p.pending[rid] = call
	p.stateMu.Unlock()
	defer func() {
		p.stateMu.Lock()
		if p.gen == gen {
			delete(p.pending, rid)
		}
		p.stateMu.Unlock()
	}()
	if err := p.writeFrame(gen, map[string]any{"api_version": 1, "id": rid, "method": method, "params": params}); err != nil {
		p.kill(gen, true, err)
		return nil, err
	}
	for cbCount := 0; ; {
		select {
		case resp := <-call.respCh:
			if resp.err != nil {
				return nil, resp.err
			}
			if okVal, _ := resp.frame["ok"].(bool); !okVal {
				errObj, _ := resp.frame["error"].(map[string]any)
				return nil, newAppHostError(firstNonEmptyRT(strVal(errObj["message"]), method+" failed"), firstNonEmptyRT(strVal(errObj["code"]), "APP_ERROR"), p.appName, "", nil)
			}
			return resp.frame["result"], nil
		case cb := <-call.cbCh:
			if cbCount++; cbCount > opts.MaxCallbacks {
				return nil, p.abortRPC(gen, fmt.Sprintf("cb budget:%s:%s", p.appName, method), "CALLBACK_BUDGET_EXCEEDED")
			}
			cbFrame := errFrame(cb.id, "FORBIDDEN_CALLBACK", "forbidden:"+cb.method)
			if allowedHostCallbacks[cb.method] {
				if res, err := call.handler(callCtx, cb.method, cb.params); err != nil {
					cbFrame = errFrame(cb.id, firstNonEmptyRT(func() string {
						if he := (*AppHostError)(nil); errors.As(err, &he) {
							return he.Code
						}
						return ""
					}(), "CALLBACK_ERROR"), err.Error())
				} else {
					cbFrame = map[string]any{"api_version": 1, "id": cb.id, "ok": true, "result": res}
				}
			}
			if err := p.writeFrame(gen, cbFrame); err != nil {
				p.kill(gen, true, err)
				return nil, err
			}
		case <-callCtx.Done():
			return nil, p.abortRPC(gen, fmt.Sprintf("timeout:%s:%s", p.appName, method), "BLOCKED_INFRA")
		}
	}
}

// Call ensures the subprocess is running and executes an api_version: 1 RPC method.
func (p *AppProcess) Call(ctx context.Context, method string, params map[string]any, opts CallOptions) (any, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Timeout <= 0 {
		opts.Timeout = p.timeout
	}
	deadline := time.Now().Add(opts.Timeout)
	gen, err := p.ensureRunning(ctx, opts.Timeout)
	if err != nil {
		return nil, err
	}
	if opts.Timeout = time.Until(deadline); opts.Timeout <= 0 {
		return nil, p.abortRPC(gen, fmt.Sprintf("timeout:%s:%s", p.appName, method), "BLOCKED_INFRA")
	}
	return p.rpc(ctx, gen, method, params, opts)
}

// Close sends a best-effort shutdown RPC and terminates the subprocess.
func (p *AppProcess) Close() {
	p.stateMu.Lock()
	alive, gen := p.running, p.gen
	p.stateMu.Unlock()
	if alive {
		_, _ = p.rpc(context.Background(), gen, "shutdown", nil, CallOptions{Timeout: 250 * time.Millisecond})
	}
	p.kill(0, false, nil)
}

type (
	// ResolvedApp describes a verified installed app ready to spawn by AppHost.
	ResolvedApp struct {
		AppName, Source, Kind, Entrypoint, AppDir        string
		Command, EnvAllowlist, EnvPrefixes, Capabilities []string
	}
	// AppResolver verifies and resolves an installed app by name.
	AppResolver func(homeDir, appName string) (ResolvedApp, error)
	// AppHostConfig configures an AppHost warm process pool.
	AppHostConfig struct {
		HomeDir, ProjectRoot, Repo, DefaultBranch, StateDir string
		Timeout                                             time.Duration
		Environ                                             map[string]string
		GlobalEnvApps                                       map[string]bool
		Resolver                                            AppResolver
	}
	// AppHost manages a pool of warm api_version: 1 subprocesses keyed by app and canonical options.
	AppHost struct {
		cfg   AppHostConfig
		mu    sync.Mutex
		procs map[string]*AppProcess
	}
)

// NewAppHost constructs an AppHost with default timeout and state directory resolution.
func NewAppHost(cfg AppHostConfig) *AppHost {
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultAppTimeout
	}
	if strings.TrimSpace(cfg.StateDir) == "" && strings.TrimSpace(cfg.HomeDir) != "" {
		cfg.StateDir = filepath.Join(cfg.HomeDir, "state")
	}
	cfg.DefaultBranch = firstNonEmptyRT(strings.TrimSpace(cfg.DefaultBranch), "main")
	return &AppHost{cfg: cfg, procs: map[string]*AppProcess{}}
}

// Process returns a warm AppProcess for appName and options, creating it on first use.
func (h *AppHost) Process(appName string, options map[string]any) (*AppProcess, error) {
	optsCopy := map[string]any{}
	maps.Copy(optsCopy, options)
	rawKey, err := json.Marshal(optsCopy)
	if err != nil {
		return nil, newAppHostError(fmt.Sprintf("bad options:%s:%v", appName, err), "CONFIG_ERROR", appName, "", err)
	}
	key := appName + "\x00" + string(rawKey)
	h.mu.Lock()
	defer h.mu.Unlock()
	if existing := h.procs[key]; existing != nil {
		return existing, nil
	}
	if h.cfg.Resolver == nil {
		return nil, newAppHostError("missing app resolver:"+appName, "BLOCKED_INFRA", appName, "", nil)
	}
	res, err := h.cfg.Resolver(h.cfg.HomeDir, appName)
	if err != nil {
		return nil, wrapHostErr(err, appName, "")
	}
	if len(res.Command) == 0 {
		return nil, newAppHostError("missing command:"+appName, "BLOCKED_INFRA", appName, res.Source, nil)
	}
	cmd := append([]string(nil), res.Command...)
	isPy := pythonExeRe.MatchString(filepath.Base(cmd[0]))
	if isPy && !slices.Contains(cmd[1:], "-B") {
		cmd = append([]string{cmd[0], "-B"}, cmd[1:]...)
	}
	allowGlobal := h.cfg.GlobalEnvApps != nil && h.cfg.GlobalEnvApps[appName]
	env, err := BuildAppEnv(h.cfg.HomeDir, h.cfg.ProjectRoot, h.cfg.Environ, ScrubAppEnvOptions{IsPython: isPy, AllowGlobalEnv: allowGlobal, EnvAllowlist: res.EnvAllowlist, EnvPrefixes: res.EnvPrefixes})
	if err != nil {
		return nil, wrapHostErr(err, appName, res.Source)
	}
	if strings.TrimSpace(res.AppDir) == "" {
		return nil, newAppHostError("missing app dir:"+appName, "BLOCKED_INFRA", appName, res.Source, nil)
	}
	h.procs[key] = NewAppProcess(AppProcessConfig{
		AppName: appName, AppKind: res.Kind, Command: cmd, ManifestCapabilities: res.Capabilities, Env: env, Dir: res.AppDir, Timeout: h.cfg.Timeout,
		InitParams: map[string]any{"app": appName, "config": map[string]any{"repo": h.cfg.Repo, "default_branch": h.cfg.DefaultBranch, "project_root": h.cfg.ProjectRoot, "options": optsCopy}, "env": map[string]any{"home_dir": h.cfg.HomeDir, "state_dir": h.cfg.StateDir}},
	})
	return h.procs[key], nil
}

func (p *AppProcess) verifyCapabilities(meta map[string]any) ([]string, []string, error) {
	if p.appKind != "artifact" {
		return append([]string(nil), p.manifestCaps...), nil, nil
	}
	rawCaps, hasCaps := meta["capabilities"]
	if !hasCaps && len(p.manifestCaps) == 0 {
		return []string{}, nil, nil
	}
	initCaps := toStringSlice(rawCaps)
	for _, mc := range p.manifestCaps {
		if !slices.Contains(initCaps, mc) {
			return nil, nil, newAppHostError(fmt.Sprintf("capability mismatch:%s: manifest declares %q not in initialize", p.appName, mc), "CAPABILITY_MISMATCH", p.appName, "", nil)
		}
	}
	eff := make([]string, 0, len(p.manifestCaps))
	for _, mc := range p.manifestCaps {
		if slices.Contains(initCaps, mc) && !slices.Contains(eff, mc) {
			eff = append(eff, mc)
		}
	}
	var drift []string
	for _, ic := range initCaps {
		if !slices.Contains(p.manifestCaps, ic) && !slices.Contains(drift, ic) {
			drift = append(drift, ic)
		}
	}
	slices.Sort(eff)
	slices.Sort(drift)
	return eff, drift, nil
}

// ProbeCapabilities starts appName if needed and returns its effective capabilities and drift.
func (h *AppHost) ProbeCapabilities(ctx context.Context, appName string, options map[string]any) ([]string, []string, error) {
	proc, err := h.Process(appName, options)
	if err != nil {
		return nil, nil, err
	}
	if _, err := proc.ensureRunning(ctx, h.cfg.Timeout); err != nil {
		return nil, nil, err
	}
	return proc.EffectiveCapabilities(), proc.CapabilityDrift(), nil
}

// Call obtains a warm AppProcess for appName and invokes method with params.
func (h *AppHost) Call(ctx context.Context, appName string, options map[string]any, method string, params map[string]any, opts CallOptions) (any, error) {
	proc, err := h.Process(appName, options)
	if err != nil {
		return nil, err
	}
	return proc.Call(ctx, method, params, opts)
}

// Close shuts down all warm subprocesses managed by the host.
func (h *AppHost) Close() {
	h.mu.Lock()
	procs := maps.Clone(h.procs)
	clear(h.procs)
	h.mu.Unlock()
	for _, p := range procs {
		p.Close()
	}
}
