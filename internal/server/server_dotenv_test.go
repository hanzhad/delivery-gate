package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/runtime"
)

func TestProjectDotenvRequiresOwnerConfirm(t *testing.T) {
	env, proj, slug, _ := setupTestEnv(t)
	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	envPath := filepath.Join(proj, ".delivery-gate", ".env")
	initial := "EXISTING_KEY=keep_val\n"
	if err := os.WriteFile(envPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		body map[string]any
	}{
		{
			name: "missing_confirm_owner",
			body: map[string]any{"set": map[string]any{"FOO": "bar"}},
		},
		{
			name: "false_confirm_owner",
			body: map[string]any{"confirm_owner": false, "set": map[string]any{"FOO": "bar"}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := doJSONReq(t, h, http.MethodPut, "/api/v1/projects/"+slug+"/env", srv.Token(), tc.body, nil)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("expected 403, got %d body=%s", rec.Code, rec.Body.String())
			}
			var resp struct {
				OK   bool   `json:"ok"`
				Code string `json:"code"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("unmarshal response: %v body=%s", err, rec.Body.String())
			}
			if resp.OK || resp.Code != "NEEDS_OWNER" {
				t.Fatalf("expected ok=false code=NEEDS_OWNER, got %+v", resp)
			}
			got, err := os.ReadFile(envPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != initial {
				t.Fatalf("dotenv modified without owner confirmation: got %q", string(got))
			}
		})
	}
}

func TestProjectDotenvSetPreservesCommentsAndNeverEchoesValues(t *testing.T) {
	env, proj, slug, _ := setupTestEnv(t)
	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	envPath := filepath.Join(proj, ".delivery-gate", ".env")
	seed := "# Project secrets\nEXISTING_KEY=keep_me_secret_123\nFOO=old_value\n"
	if err := os.WriteFile(envPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}

	body := map[string]any{
		"confirm_owner": true,
		"set": map[string]any{
			"FOO":     "bar baz",
			"NEW_KEY": "val",
		},
	}
	rec := doJSONReq(t, h, http.MethodPut, "/api/v1/projects/"+slug+"/env", srv.Token(), body, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}

	rawBody := rec.Body.String()
	for _, secret := range []string{"bar baz", "val", "keep_me_secret_123", "old_value"} {
		if strings.Contains(rawBody, secret) {
			t.Fatalf("response body leaked secret value %q: %s", secret, rawBody)
		}
	}

	var resp struct {
		OK   bool     `json:"ok"`
		Keys []string `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v body=%s", err, rawBody)
	}
	if !resp.OK {
		t.Fatalf("expected ok=true, got %+v", resp)
	}
	wantKeys := []string{"EXISTING_KEY", "FOO", "NEW_KEY"}
	if !slices.Equal(resp.Keys, wantKeys) {
		t.Fatalf("keys mismatch: got %v, want %v", resp.Keys, wantKeys)
	}

	diskBytes, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	diskText := string(diskBytes)
	if !strings.Contains(diskText, "# Project secrets") {
		t.Fatalf("expected existing comment to be preserved, got:\n%s", diskText)
	}
	if !strings.Contains(diskText, "EXISTING_KEY=keep_me_secret_123") {
		t.Fatalf("expected unrelated key to be preserved, got:\n%s", diskText)
	}

	loaded, err := runtime.LoadRepoEnv(proj, wantKeys, nil)
	if err != nil {
		t.Fatalf("LoadRepoEnv failed: %v", err)
	}
	if loaded["EXISTING_KEY"] != "keep_me_secret_123" || loaded["FOO"] != "bar baz" || loaded["NEW_KEY"] != "val" {
		t.Fatalf("loaded dotenv mismatch: %+v", loaded)
	}

	// Verify creating a fresh dotenv file when none exists.
	if err := os.Remove(envPath); err != nil {
		t.Fatal(err)
	}
	createBody := map[string]any{
		"confirm_owner": true,
		"set": map[string]any{
			"ALPHA_KEY": "hello world",
		},
	}
	createRec := doJSONReq(t, h, http.MethodPut, "/api/v1/projects/"+slug+"/env", srv.Token(), createBody, nil)
	if createRec.Code != http.StatusOK {
		t.Fatalf("expected 200 creating dotenv, got %d body=%s", createRec.Code, createRec.Body.String())
	}
	if strings.Contains(createRec.Body.String(), "hello world") {
		t.Fatalf("create response leaked secret value: %s", createRec.Body.String())
	}
	var createResp struct {
		OK   bool     `json:"ok"`
		Keys []string `json:"keys"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &createResp); err != nil {
		t.Fatalf("unmarshal create response: %v", err)
	}
	if !createResp.OK || !slices.Equal(createResp.Keys, []string{"ALPHA_KEY"}) {
		t.Fatalf("unexpected create response: %+v", createResp)
	}
	loadedCreate, err := runtime.LoadRepoEnv(proj, []string{"ALPHA_KEY"}, nil)
	if err != nil {
		t.Fatalf("LoadRepoEnv after create failed: %v", err)
	}
	if loadedCreate["ALPHA_KEY"] != "hello world" {
		t.Fatalf("created dotenv value mismatch: %+v", loadedCreate)
	}
}

func TestProjectDotenvUnsetRemovesKeyAndPreservesOthers(t *testing.T) {
	env, proj, slug, _ := setupTestEnv(t)
	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	envPath := filepath.Join(proj, ".delivery-gate", ".env")
	seed := "# Header comment\nKEEP_ME=alpha\nFOO=remove_me\nANOTHER=beta\n"
	if err := os.WriteFile(envPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}

	body := map[string]any{
		"confirm_owner": true,
		"unset":         []string{"FOO"},
	}
	rec := doJSONReq(t, h, http.MethodPut, "/api/v1/projects/"+slug+"/env", srv.Token(), body, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}

	rawBody := rec.Body.String()
	for _, secret := range []string{"alpha", "beta", "remove_me"} {
		if strings.Contains(rawBody, secret) {
			t.Fatalf("response body leaked secret value %q: %s", secret, rawBody)
		}
	}

	var resp struct {
		OK   bool     `json:"ok"`
		Keys []string `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v body=%s", err, rawBody)
	}
	wantKeys := []string{"ANOTHER", "KEEP_ME"}
	if !resp.OK || !slices.Equal(resp.Keys, wantKeys) {
		t.Fatalf("expected ok=true keys=%v, got %+v", wantKeys, resp)
	}

	diskBytes, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	diskText := string(diskBytes)
	if !strings.Contains(diskText, "# Header comment") {
		t.Fatalf("expected comment to be preserved, got:\n%s", diskText)
	}
	if strings.Contains(diskText, "FOO=") || strings.Contains(diskText, "remove_me") {
		t.Fatalf("expected FOO to be removed from dotenv, got:\n%s", diskText)
	}

	loaded, err := runtime.LoadRepoEnv(proj, []string{"ANOTHER", "FOO", "KEEP_ME"}, nil)
	if err != nil {
		t.Fatalf("LoadRepoEnv failed: %v", err)
	}
	if loaded["KEEP_ME"] != "alpha" || loaded["ANOTHER"] != "beta" {
		t.Fatalf("remaining keys mismatch: %+v", loaded)
	}
	if _, exists := loaded["FOO"]; exists {
		t.Fatalf("expected FOO to be absent after unset, got %+v", loaded)
	}
}

func TestProjectDotenvRejectsInvalidKeysAndMultilineValues(t *testing.T) {
	env, proj, slug, _ := setupTestEnv(t)
	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	envPath := filepath.Join(proj, ".delivery-gate", ".env")
	initial := "VALID_KEY=safe_value\n"
	if err := os.WriteFile(envPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		body map[string]any
	}{
		{
			name: "set_hyphen_key",
			body: map[string]any{"confirm_owner": true, "set": map[string]any{"bad-key": "ok"}},
		},
		{
			name: "set_numeric_key",
			body: map[string]any{"confirm_owner": true, "set": map[string]any{"123": "ok"}},
		},
		{
			name: "set_equals_in_key",
			body: map[string]any{"confirm_owner": true, "set": map[string]any{"A=B": "ok"}},
		},
		{
			name: "set_lowercase_key",
			body: map[string]any{"confirm_owner": true, "set": map[string]any{"lower_key": "ok"}},
		},
		{
			name: "unset_invalid_key",
			body: map[string]any{"confirm_owner": true, "unset": []string{"bad-key"}},
		},
		{
			name: "unset_numeric_key",
			body: map[string]any{"confirm_owner": true, "unset": []string{"123"}},
		},
		{
			name: "value_with_lf",
			body: map[string]any{"confirm_owner": true, "set": map[string]any{"GOOD_KEY": "line1\nline2"}},
		},
		{
			name: "value_with_cr",
			body: map[string]any{"confirm_owner": true, "set": map[string]any{"GOOD_KEY": "line1\rline2"}},
		},
		{
			name: "value_with_crlf",
			body: map[string]any{"confirm_owner": true, "set": map[string]any{"GOOD_KEY": "line1\r\nline2"}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := doJSONReq(t, h, http.MethodPut, "/api/v1/projects/"+slug+"/env", srv.Token(), tc.body, nil)
			if rec.Code < 400 || rec.Code >= 500 || rec.Code == http.StatusNotFound {
				t.Fatalf("expected non-404 4xx for %s, got %d body=%s", tc.name, rec.Code, rec.Body.String())
			}
			var resp struct {
				OK   bool   `json:"ok"`
				Code string `json:"code"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("unmarshal response: %v body=%s", err, rec.Body.String())
			}
			if resp.OK || resp.Code == "NOT_FOUND" {
				t.Fatalf("expected ok=false and non-NOT_FOUND error for %s, got %+v", tc.name, resp)
			}
			got, err := os.ReadFile(envPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != initial {
				t.Fatalf("dotenv modified on invalid request %s: got %q", tc.name, string(got))
			}
		})
	}
}

func TestProjectDotenvRejectsSymlink(t *testing.T) {
	env, proj, slug, _ := setupTestEnv(t)
	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	target := filepath.Join(t.TempDir(), "outside.env")
	targetInitial := "TARGET_KEY=original\n"
	if err := os.WriteFile(target, []byte(targetInitial), 0o600); err != nil {
		t.Fatal(err)
	}

	envPath := filepath.Join(proj, ".delivery-gate", ".env")
	if err := os.Remove(envPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, envPath); err != nil {
		t.Fatalf("create dotenv symlink: %v", err)
	}

	body := map[string]any{
		"confirm_owner": true,
		"set": map[string]any{
			"FOO": "bar",
		},
	}
	rec := doJSONReq(t, h, http.MethodPut, "/api/v1/projects/"+slug+"/env", srv.Token(), body, nil)
	if rec.Code < 400 || rec.Code == http.StatusNotFound {
		t.Fatalf("expected non-404 error for symlinked dotenv, got %d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK   bool   `json:"ok"`
		Code string `json:"code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v body=%s", err, rec.Body.String())
	}
	if resp.OK || resp.Code == "NOT_FOUND" {
		t.Fatalf("expected ok=false and non-NOT_FOUND error for symlinked dotenv, got %+v", resp)
	}

	targetBytes, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(targetBytes) != targetInitial {
		t.Fatalf("symlink target was modified: got %q", string(targetBytes))
	}
	info, err := os.Lstat(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected dotenv path to remain a symlink, mode=%v", info.Mode())
	}
}