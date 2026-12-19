package contracttest

import (
	"context"
	"testing"
)

// CallbackHandler handles a reverse host.* RPC callback during an active Call.
type CallbackHandler func(ctx context.Context, method string, params map[string]any) (any, error)

// CallOptions configures callback dispatch and call budgets for a single RPC call.
type CallOptions struct {
	MaxCallbacks    int
	CallbackHandler CallbackHandler
}

// ErrorInfo classifies a structured RPC or transport error from ProtocolHarness.Call.
type ErrorInfo struct {
	Code    string
	IsInfra bool
	Message string
}

// ProtocolHarness adapts a subprocess host under test to RunAppProtocolContract.
type ProtocolHarness struct {
	Call          func(ctx context.Context, method string, params map[string]any, opts CallOptions) (any, error)
	Close         func()
	Metadata      func() map[string]any
	ClassifyError func(err error) (ErrorInfo, bool)

	EchoMethod              string
	InvalidMethod           string
	FindingsMethod          string
	BlockedInfraMethod      string
	CallbackAllowedMethod   string
	CallbackNoParentMethod  string
	CallbackForbiddenMethod string
	CallbackBudgetMethod    string
	SkipCallbacks           bool
}

func defaultMethod(v, fallback string) string {
	if v != "" {
		return v
	}
	return fallback
}

// RunAppProtocolContract verifies the api_version 1 lifecycle, error separation,
// host.* callback allowlist and budget, and parent_id-omitted callback support.
func RunAppProtocolContract(t *testing.T, makeHarness func(t *testing.T) ProtocolHarness) {
	t.Helper()

	t.Run("lifecycle_initialize_call_shutdown", func(t *testing.T) {
		h := makeHarness(t)
		defer h.Close()

		echoMethod := defaultMethod(h.EchoMethod, "echo")
		ctx := context.Background()

		if _, err := h.Call(ctx, echoMethod, map[string]any{"seq": 1}, CallOptions{}); err != nil {
			t.Fatalf("first %s call failed: %v", echoMethod, err)
		}
		if h.Metadata != nil {
			if meta := h.Metadata(); meta == nil {
				t.Fatalf("expected non-nil initialize metadata after first call")
			}
		}
		if _, err := h.Call(ctx, echoMethod, map[string]any{"seq": 2}, CallOptions{}); err != nil {
			t.Fatalf("second %s call failed: %v", echoMethod, err)
		}
		h.Close()
		if _, err := h.Call(ctx, echoMethod, map[string]any{"seq": 3}, CallOptions{}); err != nil {
			t.Fatalf("post-shutdown %s call failed: %v", echoMethod, err)
		}
	})

	t.Run("error_separation_infra_vs_contract", func(t *testing.T) {
		h := makeHarness(t)
		defer h.Close()
		ctx := context.Background()

		cases := []struct {
			name      string
			method    string
			wantCode  string
			wantInfra bool
		}{
			{
				name:      "blocked_infra",
				method:    defaultMethod(h.BlockedInfraMethod, "return_blocked"),
				wantCode:  "BLOCKED_INFRA",
				wantInfra: true,
			},
			{
				name:      "invalid",
				method:    defaultMethod(h.InvalidMethod, "return_invalid"),
				wantCode:  "INVALID",
				wantInfra: false,
			},
			{
				name:      "findings",
				method:    defaultMethod(h.FindingsMethod, "return_findings"),
				wantCode:  "FINDINGS",
				wantInfra: false,
			},
		}
		for _, tc := range cases {
			_, err := h.Call(ctx, tc.method, nil, CallOptions{})
			if err == nil {
				t.Fatalf("%s (%s): expected error, got nil", tc.name, tc.method)
			}
			info, ok := h.ClassifyError(err)
			if !ok {
				t.Fatalf("%s (%s): ClassifyError returned false for %v", tc.name, tc.method, err)
			}
			if info.Code != tc.wantCode || info.IsInfra != tc.wantInfra {
				t.Errorf("%s (%s): got code=%q isInfra=%v, want code=%q isInfra=%v",
					tc.name, tc.method, info.Code, info.IsInfra, tc.wantCode, tc.wantInfra)
			}
		}
	})

	t.Run("callbacks_allowlist_budget_and_omitted_parent_id", func(t *testing.T) {
		h := makeHarness(t)
		defer h.Close()
		if h.SkipCallbacks {
			return
		}
		ctx := context.Background()

		// Allowed callback with parent_id succeeds.
		allowedMethod := defaultMethod(h.CallbackAllowedMethod, "callback_allowed")
		var seenAllowed string
		res, err := h.Call(ctx, allowedMethod, nil, CallOptions{
			CallbackHandler: func(_ context.Context, method string, params map[string]any) (any, error) {
				seenAllowed = method
				return map[string]any{"files": 2, "repo": params["repo"]}, nil
			},
		})
		if err != nil {
			t.Fatalf("%s failed: %v", allowedMethod, err)
		}
		if seenAllowed != "host.forge_compare" {
			t.Errorf("%s callback method = %q, want host.forge_compare", allowedMethod, seenAllowed)
		}
		assertCallbackOK(t, allowedMethod, res)

		// Callback without parent_id matches sdk.App.CallHost wire format.
		noParentMethod := defaultMethod(h.CallbackNoParentMethod, "callback_no_parent_id")
		var seenNoParent string
		resNoParent, err := h.Call(ctx, noParentMethod, nil, CallOptions{
			CallbackHandler: func(_ context.Context, method string, params map[string]any) (any, error) {
				seenNoParent = method
				return map[string]any{"files": 1, "repo": params["repo"]}, nil
			},
		})
		if err != nil {
			t.Fatalf("%s failed: %v", noParentMethod, err)
		}
		if seenNoParent != "host.forge_compare" {
			t.Errorf("%s callback method = %q, want host.forge_compare", noParentMethod, seenNoParent)
		}
		assertCallbackOK(t, noParentMethod, resNoParent)

		// Non-allowlisted callback returns FORBIDDEN_CALLBACK without invoking the handler.
		forbMethod := defaultMethod(h.CallbackForbiddenMethod, "callback_forbidden")
		invoked := false
		resForb, err := h.Call(ctx, forbMethod, nil, CallOptions{
			CallbackHandler: func(_ context.Context, _ string, _ map[string]any) (any, error) {
				invoked = true
				return nil, nil
			},
		})
		if err != nil {
			t.Fatalf("%s failed: %v", forbMethod, err)
		}
		if invoked {
			t.Errorf("%s invoked callback handler for forbidden method", forbMethod)
		}
		assertCallbackErrorCode(t, forbMethod, resForb, "FORBIDDEN_CALLBACK")

		// Exceeding MaxCallbacks aborts with CALLBACK_BUDGET_EXCEEDED.
		budgetMethod := defaultMethod(h.CallbackBudgetMethod, "callback_budget")
		_, err = h.Call(ctx, budgetMethod, nil, CallOptions{
			MaxCallbacks: 2,
			CallbackHandler: func(_ context.Context, _ string, _ map[string]any) (any, error) {
				return map[string]any{"ok": true}, nil
			},
		})
		if err == nil {
			t.Fatalf("%s: expected CALLBACK_BUDGET_EXCEEDED, got nil", budgetMethod)
		}
		info, ok := h.ClassifyError(err)
		if !ok || info.Code != "CALLBACK_BUDGET_EXCEEDED" {
			t.Fatalf("%s: got (%+v, ok=%v), want CALLBACK_BUDGET_EXCEEDED", budgetMethod, info, ok)
		}
	})
}

func assertCallbackOK(t *testing.T, label string, res any) {
	t.Helper()
	top, ok := res.(map[string]any)
	if !ok {
		t.Fatalf("%s: expected map result, got %T", label, res)
	}
	cbResp, ok := top["cb_resp"].(map[string]any)
	if !ok {
		t.Fatalf("%s: expected cb_resp map, got %v", label, top)
	}
	if okVal, _ := cbResp["ok"].(bool); !okVal {
		t.Errorf("%s: expected cb_resp.ok=true, got %v", label, cbResp)
	}
}

func assertCallbackErrorCode(t *testing.T, label string, res any, wantCode string) {
	t.Helper()
	top, ok := res.(map[string]any)
	if !ok {
		t.Fatalf("%s: expected map result, got %T", label, res)
	}
	cbResp, ok := top["cb_resp"].(map[string]any)
	if !ok {
		t.Fatalf("%s: expected cb_resp map, got %v", label, top)
	}
	errObj, ok := cbResp["error"].(map[string]any)
	if !ok {
		t.Fatalf("%s: expected cb_resp.error map, got %v", label, cbResp)
	}
	if errObj["code"] != wantCode {
		t.Errorf("%s: cb_resp.error.code = %v, want %q", label, errObj["code"], wantCode)
	}
}
