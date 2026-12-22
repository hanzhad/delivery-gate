package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/runtime/contracttest"
)

func TestHelperProcess(t *testing.T) {
	if os.Getenv("DG_GO_HELPER_PROCESS") != "1" {
		return
	}
	reader := bufio.NewReader(os.Stdin)
	enc := json.NewEncoder(os.Stdout)
	callCount := 0
	initialized := false
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			os.Exit(0)
		}
		var req map[string]any
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			os.Exit(2)
		}
		id := req["id"]
		method, _ := req["method"].(string)
		params, _ := req["params"].(map[string]any)
		if method != "initialize" && !initialized {
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          false,
				"error":       map[string]any{"code": "PROTOCOL_VIOLATION", "message": "call before initialize"},
			})
			continue
		}
		switch method {
		case "initialize":
			if gateAddr := os.Getenv("DG_INIT_GATE_ADDR"); gateAddr != "" {
				if conn, dialErr := net.Dial("tcp", gateAddr); dialErr == nil {
					_, _ = io.ReadAll(conn)
					_ = conn.Close()
				}
			}
			initialized = true
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          true,
				"result": map[string]any{
					"pid":        os.Getpid(),
					"app_secret": os.Getenv("APP_SECRET"),
					"os_secret":  os.Getenv("UNDECLARED_OS_SECRET"),
					"params":     params,
				},
			})
		case "echo":
			callCount++
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          true,
				"result": map[string]any{
					"pid":      os.Getpid(),
					"call_num": callCount,
					"params":   params,
				},
			})
		case "return_invalid":
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          false,
				"error": map[string]any{
					"code":    "INVALID",
					"message": "missing ticket reference",
				},
			})
		case "return_findings":
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          false,
				"error": map[string]any{
					"code":    "FINDINGS",
					"message": "2 review findings",
				},
			})
		case "return_blocked":
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          false,
				"error": map[string]any{
					"code":    "BLOCKED_INFRA",
					"message": "daemon offline",
				},
			})
		case "crash_with_stderr":
			noise := strings.Repeat("X", 5000)
			fmt.Fprintf(os.Stderr, "%s ghp_%s Bearer secret.jwt.tok api_key=supersecret999 TAIL_MARKER_END\n", noise, strings.Repeat("a", 36))
			os.Exit(1)
		case "hang":
			_, _ = reader.ReadByte()
			os.Exit(0)
		case "bad_json":
			_, _ = os.Stdout.WriteString("{not-valid-json\n")
		case "echo_eof_no_newline":
			raw, _ := json.Marshal(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          true,
				"result":      map[string]any{"pid": os.Getpid()},
			})
			_, _ = os.Stdout.Write(raw)
			os.Exit(0)
		case "callback_allowed":
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          901,
				"parent_id":   id,
				"method":      "host.forge_compare",
				"params":      map[string]any{"repo": "acme/demo"},
			})
			cbLine, err := reader.ReadString('\n')
			if err != nil {
				os.Exit(3)
			}
			var cbResp map[string]any
			_ = json.Unmarshal([]byte(cbLine), &cbResp)
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          true,
				"result":      map[string]any{"cb_resp": cbResp},
			})
		case "callback_no_parent_id":
			// Omit parent_id to match sdk.App.CallHost wire format.
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          903,
				"method":      "host.forge_compare",
				"params":      map[string]any{"repo": "acme/demo"},
			})
			cbLine, err := reader.ReadString('\n')
			if err != nil {
				os.Exit(3)
			}
			var cbResp map[string]any
			_ = json.Unmarshal([]byte(cbLine), &cbResp)
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          true,
				"result":      map[string]any{"cb_resp": cbResp},
			})
		case "callback_method":
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          904,
				"parent_id":   id,
				"method":      params["method"],
				"params":      params["cb_params"],
			})
			cbLine, err := reader.ReadString('\n')
			if err != nil {
				os.Exit(3)
			}
			var cbResp map[string]any
			_ = json.Unmarshal([]byte(cbLine), &cbResp)
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          true,
				"result":      map[string]any{"cb_resp": cbResp},
			})
		case "callback_forbidden":
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          902,
				"parent_id":   id,
				"method":      "host.evil_op",
				"params":      map[string]any{},
			})
			cbLine, err := reader.ReadString('\n')
			if err != nil {
				os.Exit(3)
			}
			var cbResp map[string]any
			_ = json.Unmarshal([]byte(cbLine), &cbResp)
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          true,
				"result":      map[string]any{"cb_resp": cbResp},
			})
		case "callback_budget":
			for i := 1; i <= 3; i++ {
				_ = enc.Encode(map[string]any{
					"api_version": 1,
					"id":          910 + i,
					"parent_id":   id,
					"method":      "host.forge_compare",
					"params":      map[string]any{"step": i},
				})
				if _, err := reader.ReadString('\n'); err != nil {
					os.Exit(0)
				}
			}
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{}})
		case "shutdown":
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{}})
			os.Exit(0)
		default:
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          false,
				"error":       map[string]any{"code": "APP_ERROR", "message": "unknown method: " + method},
			})
		}
	}
}

func helperCommand() []string {
	return []string{os.Args[0], "-test.run=^TestHelperProcess$"}
}

func newHelperAppProcess(t *testing.T, extraEnv map[string]string) *AppProcess {
	t.Helper()
	env := map[string]string{
		"DG_GO_HELPER_PROCESS": "1",
	}
	for k, v := range extraEnv {
		env[k] = v
	}
	proc := NewAppProcess(AppProcessConfig{
		AppName:    "helper-app",
		Command:    helperCommand(),
		Env:        env,
		Dir:        t.TempDir(),
		InitParams: map[string]any{"app": "helper-app"},
		Timeout:    5 * time.Second,
	})
	t.Cleanup(proc.Close)
	return proc
}

func TestRedactStderrTailAndSecrets(t *testing.T) {
	ghTok := "ghp_" + strings.Repeat("b", 36)
	raw := strings.Repeat("A", 5000) + " " + ghTok + " Bearer tok.abc.123 Bearer Bearer api_key=mysecret TAIL_OK"
	redacted := RedactStderr(raw)
	if len(redacted) > MaxStderrTailBytes {
		t.Fatalf("len(redacted) = %d, want <= %d", len(redacted), MaxStderrTailBytes)
	}
	if !strings.Contains(redacted, "TAIL_OK") {
		t.Errorf("expected tail marker preserved, got %q", redacted)
	}
	if strings.Contains(redacted, ghTok) || strings.Contains(redacted, "tok.abc.123") || strings.Contains(redacted, "mysecret") {
		t.Errorf("secrets leaked in redacted stderr: %q", redacted)
	}
	if !strings.Contains(redacted, "Bearer Bearer") {
		t.Errorf("expected literal 'Bearer Bearer' preserved, got %q", redacted)
	}
	if !strings.Contains(redacted, "[REDACTED]") {
		t.Errorf("expected [REDACTED] placeholder in output")
	}
}

func TestAppProcessWarmReuseAndErrorSeparation(t *testing.T) {
	proc := newHelperAppProcess(t, nil)

	r1, err := proc.Call(context.Background(), "echo", map[string]any{"k": "v1"}, CallOptions{})
	if err != nil {
		t.Fatalf("first echo failed: %v", err)
	}
	m1, ok := r1.(map[string]any)
	if !ok {
		t.Fatalf("first echo result type = %T, want map[string]any", r1)
	}

	r2, err := proc.Call(context.Background(), "echo", map[string]any{"k": "v2"}, CallOptions{})
	if err != nil {
		t.Fatalf("second echo failed: %v", err)
	}
	m2 := r2.(map[string]any)
	if m1["pid"] != m2["pid"] {
		t.Errorf("warm process not reused: pid1=%v pid2=%v", m1["pid"], m2["pid"])
	}
	if m2["call_num"] != float64(2) {
		t.Errorf("call_num = %v, want 2", m2["call_num"])
	}

	// INVALID error does not mark infra failure and keeps warm process alive.
	_, err = proc.Call(context.Background(), "return_invalid", nil, CallOptions{})
	var he *AppHostError
	if !errors.As(err, &he) {
		t.Fatalf("expected *AppHostError, got %T (%v)", err, err)
	}
	if he.Code != "INVALID" {
		t.Errorf("Code = %q, want INVALID", he.Code)
	}
	if IsInfraError(err) {
		t.Errorf("expected IsInfraError(INVALID) == false")
	}
	if strings.Contains(he.Error(), "delivery-gate ") {
		t.Errorf("did not expect infra recovery hint on INVALID error: %q", he.Error())
	}

	// FINDINGS error stays non-infra.
	_, err = proc.Call(context.Background(), "return_findings", nil, CallOptions{})
	if !errors.As(err, &he) || he.Code != "FINDINGS" || IsInfraError(err) {
		t.Fatalf("expected non-infra FINDINGS error, got %v", err)
	}

	// BLOCKED_INFRA error is classified as infra with recovery hint.
	_, err = proc.Call(context.Background(), "return_blocked", nil, CallOptions{})
	if !errors.As(err, &he) || he.Code != "BLOCKED_INFRA" || !IsInfraError(err) {
		t.Fatalf("expected infra BLOCKED_INFRA error, got %v", err)
	}
	if !strings.Contains(he.Error(), "delivery-gate ") {
		t.Errorf("expected recovery hint on BLOCKED_INFRA error: %q", he.Error())
	}

	// Warm process is still alive after app-level errors.
	r3, err := proc.Call(context.Background(), "echo", nil, CallOptions{})
	if err != nil {
		t.Fatalf("third echo failed: %v", err)
	}
	if r3.(map[string]any)["pid"] != m1["pid"] {
		t.Errorf("expected same warm pid after app-level errors")
	}
}

func TestAppProcessCrash4KiBRedactedStderrAndRecovery(t *testing.T) {
	proc := newHelperAppProcess(t, nil)
	r1, err := proc.Call(context.Background(), "echo", nil, CallOptions{})
	if err != nil {
		t.Fatalf("initial echo failed: %v", err)
	}
	pid1 := r1.(map[string]any)["pid"]

	_, err = proc.Call(context.Background(), "crash_with_stderr", nil, CallOptions{})
	var he *AppHostError
	if !errors.As(err, &he) {
		t.Fatalf("expected *AppHostError on crash, got %T (%v)", err, err)
	}
	if he.Code != "BLOCKED_INFRA" || !IsInfraError(err) {
		t.Errorf("expected BLOCKED_INFRA on crash, got code=%q", he.Code)
	}
	msg := he.Error()
	if !strings.Contains(msg, "TAIL_MARKER_END") || !strings.Contains(msg, "[REDACTED]") {
		t.Errorf("expected redacted stderr tail in error message: %q", msg)
	}
	if strings.Contains(msg, "ghp_"+strings.Repeat("a", 36)) || strings.Contains(msg, "secret.jwt.tok") || strings.Contains(msg, "supersecret999") {
		t.Errorf("secret leaked in crash error message: %q", msg)
	}
	if len(proc.StderrTail()) > MaxStderrTailBytes {
		t.Errorf("StderrTail exceeded %d bytes: %d", MaxStderrTailBytes, len(proc.StderrTail()))
	}

	// Subsequent call respawns cleanly.
	r2, err := proc.Call(context.Background(), "echo", nil, CallOptions{})
	if err != nil {
		t.Fatalf("recovery echo failed: %v", err)
	}
	if r2.(map[string]any)["pid"] == pid1 {
		t.Errorf("expected new pid after crash respawn, got same pid %v", pid1)
	}
}

func TestAppProcessTimeoutKillsSubprocess(t *testing.T) {
	proc := newHelperAppProcess(t, nil)
	_, err := proc.Call(context.Background(), "hang", nil, CallOptions{Timeout: 50 * time.Millisecond})
	var he *AppHostError
	if !errors.As(err, &he) {
		t.Fatalf("expected *AppHostError on timeout, got %T (%v)", err, err)
	}
	if he.Code != "BLOCKED_INFRA" || !strings.Contains(he.Error(), "timeout:") {
		t.Errorf("expected BLOCKED_INFRA timeout error, got code=%q msg=%q", he.Code, he.Error())
	}

	// Respawns cleanly after timeout kill.
	if _, err := proc.Call(context.Background(), "echo", nil, CallOptions{}); err != nil {
		t.Fatalf("echo after timeout failed: %v", err)
	}
}

func TestAppProcessCallbacksAllowlistAndBudget(t *testing.T) {
	proc := newHelperAppProcess(t, nil)

	// Allowed callback succeeds.
	res, err := proc.Call(context.Background(), "callback_allowed", nil, CallOptions{
		CallbackHandler: func(_ context.Context, method string, params map[string]any) (any, error) {
			if method != "host.forge_compare" {
				t.Errorf("unexpected callback method: %q", method)
			}
			return map[string]any{"files": 2, "repo": params["repo"]}, nil
		},
	})
	if err != nil {
		t.Fatalf("callback_allowed failed: %v", err)
	}
	cbResp := res.(map[string]any)["cb_resp"].(map[string]any)
	if okVal, _ := cbResp["ok"].(bool); !okVal {
		t.Fatalf("expected ok=true callback response, got %v", cbResp)
	}

	// Forbidden callback returns FORBIDDEN_CALLBACK without invoking handler.
	called := false
	resForb, err := proc.Call(context.Background(), "callback_forbidden", nil, CallOptions{
		CallbackHandler: func(_ context.Context, _ string, _ map[string]any) (any, error) {
			called = true
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("callback_forbidden failed: %v", err)
	}
	if called {
		t.Errorf("handler must not be invoked for forbidden callback")
	}
	forbErr := resForb.(map[string]any)["cb_resp"].(map[string]any)["error"].(map[string]any)
	if forbErr["code"] != "FORBIDDEN_CALLBACK" {
		t.Errorf("forbidden callback code = %v, want FORBIDDEN_CALLBACK", forbErr["code"])
	}

	// Exceeding MaxCallbacks aborts with CALLBACK_BUDGET_EXCEEDED.
	_, err = proc.Call(context.Background(), "callback_budget", nil, CallOptions{
		MaxCallbacks: 2,
		CallbackHandler: func(_ context.Context, _ string, _ map[string]any) (any, error) {
			return map[string]any{"ok": true}, nil
		},
	})
	var he *AppHostError
	if !errors.As(err, &he) || he.Code != "CALLBACK_BUDGET_EXCEEDED" {
		t.Fatalf("expected CALLBACK_BUDGET_EXCEEDED, got %v", err)
	}
}

func TestAppHostPoolWarmReuseAndRepoEnvInjection(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(repo, ".delivery-gate"), 0o755); err != nil {
		t.Fatalf("mkdir repo .delivery-gate: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".delivery-gate", ".env"), []byte("APP_SECRET=from-repo-dotenv\n"), 0o600); err != nil {
		t.Fatalf("write repo .env: %v", err)
	}

	appDir := filepath.Join(home, "apps", "demo-app")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatalf("mkdir appDir: %v", err)
	}

	host := NewAppHost(AppHostConfig{
		HomeDir:       home,
		ProjectRoot:   repo,
		Repo:          "acme/demo",
		DefaultBranch: "main",
		Timeout:       5 * time.Second,
		Environ: map[string]string{
			"PATH":                 os.Getenv("PATH"),
			"DG_GO_HELPER_PROCESS": "1",
			"APP_SECRET":           "from-os",
			"UNDECLARED_OS_SECRET": "must-not-leak",
		},
		Resolver: func(_, appName string) (ResolvedApp, error) {
			return ResolvedApp{
				AppName:      appName,
				Kind:         "script",
				AppDir:       appDir,
				Command:      helperCommand(),
				EnvAllowlist: []string{"DG_GO_HELPER_PROCESS", "APP_SECRET"},
			}, nil
		},
	})
	defer host.Close()

	p1, err := host.Process("demo-app", map[string]any{"b": 2, "a": 1})
	if err != nil {
		t.Fatalf("host.Process #1 failed: %v", err)
	}
	p2, err := host.Process("demo-app", map[string]any{"a": 1, "b": 2})
	if err != nil {
		t.Fatalf("host.Process #2 failed: %v", err)
	}
	if p1 != p2 {
		t.Fatalf("expected warm process pool reuse for identical canonical options")
	}

	if _, err := host.Call(context.Background(), "demo-app", map[string]any{"a": 1, "b": 2}, "echo", nil, CallOptions{}); err != nil {
		t.Fatalf("host.Call failed: %v", err)
	}
	meta := p1.Metadata()
	if meta["app_secret"] != "from-repo-dotenv" {
		t.Errorf("app_secret = %v, want from-repo-dotenv", meta["app_secret"])
	}
	if meta["os_secret"] != "" {
		t.Errorf("undeclared os_secret leaked: %v", meta["os_secret"])
	}

	// Valid 0600 global .env does not leak into project-only host (GlobalEnvApps == nil).
	envPath := filepath.Join(home, ".env")
	if err := os.WriteFile(envPath, []byte("APP_SECRET=global\n"), 0o600); err != nil {
		t.Fatalf("write global .env: %v", err)
	}
	p3, err := host.Process("demo-app", map[string]any{"different": true})
	if err != nil {
		t.Fatalf("Process with valid 0600 global .env failed: %v", err)
	}
	if _, err := p3.Call(context.Background(), "echo", map[string]any{"k": "v"}, CallOptions{}); err != nil {
		t.Fatalf("Call on p3: %v", err)
	}
	if p3.Metadata()["app_secret"] != "from-repo-dotenv" {
		t.Errorf("app_secret = %v, want from-repo-dotenv (must not leak global .env)", p3.Metadata()["app_secret"])
	}
	_ = os.Remove(envPath)

	// Invalid directory global .env blocks new process creation with CONFIG_ERROR.
	if err := os.Mkdir(envPath, 0o700); err != nil {
		t.Fatalf("mkdir global .env: %v", err)
	}
	_, err = host.Process("demo-app", map[string]any{"bad_env": true})
	var he *AppHostError
	if !errors.As(err, &he) || he.Code != "CONFIG_ERROR" {
		t.Fatalf("expected CONFIG_ERROR for invalid global .env, got %v", err)
	}
}

func TestAppProcessConcurrentCallWaitsForInitialize(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen init gate: %v", err)
	}
	defer func() { _ = ln.Close() }()

	proc := newHelperAppProcess(t, map[string]string{"DG_INIT_GATE_ADDR": ln.Addr().String()})

	var wg sync.WaitGroup
	errs := make([]error, 2)
	pids := make([]any, 2)
	metas := make([]any, 2)

	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res, err := proc.Call(context.Background(), "echo", map[string]any{"worker": idx}, CallOptions{})
			if err != nil {
				errs[idx] = err
				return
			}
			pids[idx] = res.(map[string]any)["pid"]
			metas[idx] = proc.Metadata()["pid"]
		}(i)
	}

	conn, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept init gate: %v", err)
	}
	_ = conn.Close()
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent call %d failed: %v", i, err)
		}
	}
	if pids[0] == nil || pids[0] != pids[1] {
		t.Fatalf("expected same pid across concurrent calls, got %v and %v", pids[0], pids[1])
	}
	if metas[0] == nil || metas[1] == nil {
		t.Fatalf("expected populated Metadata after concurrent Call, got %v and %v", metas[0], metas[1])
	}
}

func TestAppProcessEOFWithoutNewlineRespawns(t *testing.T) {
	proc := newHelperAppProcess(t, nil)

	r1, err := proc.Call(context.Background(), "echo_eof_no_newline", nil, CallOptions{})
	if err != nil {
		t.Fatalf("echo_eof_no_newline failed: %v", err)
	}
	pid1 := r1.(map[string]any)["pid"]

	r2, err := proc.Call(context.Background(), "echo", nil, CallOptions{})
	if err != nil {
		t.Fatalf("second echo after EOF without newline failed: %v", err)
	}
	if pid2 := r2.(map[string]any)["pid"]; pid2 == pid1 {
		t.Fatalf("expected respawn with new pid after EOF without newline, got same pid %v", pid1)
	}
}

func newAppProcessProtocolHarness(proc *AppProcess) contracttest.ProtocolHarness {
	return contracttest.ProtocolHarness{
		Call: func(ctx context.Context, method string, params map[string]any, opts contracttest.CallOptions) (any, error) {
			var cb CallbackHandler
			if opts.CallbackHandler != nil {
				cb = func(cbCtx context.Context, cbMethod string, cbParams map[string]any) (any, error) {
					return opts.CallbackHandler(cbCtx, cbMethod, cbParams)
				}
			}
			return proc.Call(ctx, method, params, CallOptions{
				MaxCallbacks:    opts.MaxCallbacks,
				CallbackHandler: cb,
			})
		},
		Close:    proc.Close,
		Metadata: proc.Metadata,
		ClassifyError: func(err error) (contracttest.ErrorInfo, bool) {
			var he *AppHostError
			if !errors.As(err, &he) {
				return contracttest.ErrorInfo{}, false
			}
			return contracttest.ErrorInfo{
				Code:    he.Code,
				IsInfra: IsInfraError(err),
				Message: he.Error(),
			}, true
		},
	}
}

func TestAppProcessSatisfiesProtocolContract(t *testing.T) {
	contracttest.RunAppProtocolContract(t, func(t *testing.T) contracttest.ProtocolHarness {
		return newAppProcessProtocolHarness(newHelperAppProcess(t, nil))
	})
}

func TestRedactStderrCSRFSecrets(t *testing.T) {
	cases := []struct {
		name   string
		input  string
		secret string
	}{
		{
			name:   "antigravity_csrf_env",
			input:  "rpc failed: ANTIGRAVITY_CSRF_TOKEN=secret123 while connecting",
			secret: "secret123",
		},
		{
			name:   "custom_csrf_env_quoted",
			input:  "MY_APP_CSRF_TOKEN='quoted_csrf_42'; retrying",
			secret: "quoted_csrf_42",
		},
		{
			name:   "lowercase_csrf_header",
			input:  "header x-antigravity-csrf-token: csrf_val_999 rejected",
			secret: "csrf_val_999",
		},
		{
			name:   "mixedcase_csrf_header",
			input:  "X-Custom-CSRF-Token: topsecret_hdr, status=403",
			secret: "topsecret_hdr",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactStderr(tc.input)
			if strings.Contains(got, tc.secret) {
				t.Errorf("RedactStderr(%q) leaked %q: %q", tc.input, tc.secret, got)
			}
			if !strings.Contains(got, "[REDACTED]") {
				t.Errorf("RedactStderr(%q) missing [REDACTED]: %q", tc.input, got)
			}
		})
	}
}

func TestAppProcessCallbacksAllowlistForgeTreeAndMergeBase(t *testing.T) {
	proc := newHelperAppProcess(t, nil)

	for _, tc := range []struct {
		method string
		params map[string]any
	}{
		{method: "host.forge_commit_tree", params: map[string]any{"repo": "acme/demo", "sha": "abc123"}},
		{method: "host.forge_merge_base", params: map[string]any{"repo": "acme/demo", "base_oid": "111", "head_oid": "222"}},
	} {
		t.Run(tc.method, func(t *testing.T) {
			if !allowedHostCallbacks[tc.method] {
				t.Errorf("allowedHostCallbacks[%q] = false, want true", tc.method)
			}
			var seenMethod string
			res, err := proc.Call(context.Background(), "callback_method", map[string]any{
				"method":    tc.method,
				"cb_params": tc.params,
			}, CallOptions{
				CallbackHandler: func(_ context.Context, method string, params map[string]any) (any, error) {
					seenMethod = method
					return map[string]any{"handled": method, "repo": params["repo"]}, nil
				},
			})
			if err != nil {
				t.Fatalf("callback_method(%s) failed: %v", tc.method, err)
			}
			cbResp := res.(map[string]any)["cb_resp"].(map[string]any)
			if okVal, _ := cbResp["ok"].(bool); !okVal {
				t.Fatalf("expected ok=true for %s callback, got %v", tc.method, cbResp)
			}
			if seenMethod != tc.method {
				t.Errorf("handler saw method %q, want %q", seenMethod, tc.method)
			}
		})
	}
}
