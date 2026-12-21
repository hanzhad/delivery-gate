// Package sdktest provides contract verification helpers for SDK plugins.
package sdktest

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"slices"
	"sort"
	"testing"

	"github.com/hanzhad/delivery-gate/sdk"
)

type manifestDoc struct {
	Name         string   `json:"name"`
	APIVersion   int      `json:"api_version"`
	Provides     []string `json:"provides"`
	Capabilities []string `json:"capabilities"`
}

func loadManifest(t *testing.T, p string) manifestDoc {
	t.Helper()
	b, err := os.ReadFile(p)
	var mf manifestDoc
	if err != nil || json.Unmarshal(b, &mf) != nil || mf.APIVersion != sdk.APIVersion {
		t.Fatalf("invalid manifest %s (err=%v api_version=%d)", p, err, mf.APIVersion)
	}
	mf.Provides, mf.Capabilities = append([]string{}, mf.Provides...), append([]string{}, mf.Capabilities...)
	sort.Strings(mf.Provides)
	sort.Strings(mf.Capabilities)
	return mf
}

func toStrings(raw any) []string {
	arr, ok := raw.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, v := range arr {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func runProtocol(t *testing.T, w io.Writer, r io.Reader, mf manifestDoc) {
	t.Helper()
	enc, dec := json.NewEncoder(w), json.NewDecoder(r)
	call := func(req map[string]any) map[string]any {
		var resp map[string]any
		if err := enc.Encode(req); err != nil {
			t.Fatalf("encode: %v", err)
		}
		if err := dec.Decode(&resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return resp
	}
	initResp := call(map[string]any{"api_version": 1, "id": 1, "method": "initialize", "params": map[string]any{}})
	res, _ := initResp["result"].(map[string]any)
	if initResp["ok"] != true || res["name"] != mf.Name || !slices.Equal(toStrings(res["provides"]), mf.Provides) {
		t.Fatalf("initialize mismatch: %v", initResp)
	}
	if got := toStrings(res["capabilities"]); got == nil || !slices.Equal(got, mf.Capabilities) {
		t.Errorf("capabilities = %#v, want %v", res["capabilities"], mf.Capabilities)
	}
	id := 2
	for _, tc := range []struct {
		cap, method string
		params      map[string]any
	}{
		{sdk.CapGlobalRulesSync, "harness.sync_rules", map[string]any{"scope": "global"}},
		{sdk.CapSessionTranscript, "harness.session_transcript", map[string]any{}},
		{sdk.CapSessionSpawn, "harness.session_spawn", map[string]any{}},
		{sdk.CapPlanSync, "tracker.ensure_plan_tickets", map[string]any{}},
		{sdk.CapDiffCheck, "reviewer.diff_check", map[string]any{}},
	} {
		if !slices.Contains(mf.Capabilities, tc.cap) {
			if errObj, _ := call(map[string]any{"api_version": 1, "id": id, "method": tc.method, "params": tc.params})["error"].(map[string]any); errObj["code"] != sdk.ErrCodeUnsupportedCapability {
				t.Errorf("%s error = %v", tc.method, errObj)
			}
			id++
		}
	}
	if errObj, _ := call(map[string]any{"api_version": 1, "id": id, "method": "contract.unknown", "params": map[string]any{}})["error"].(map[string]any); errObj["code"] != sdk.ErrCodeMethodNotFound {
		t.Errorf("unknown error = %v", errObj)
	}
	if errObj, _ := call(map[string]any{"api_version": 2, "id": id + 1, "method": "initialize", "params": map[string]any{}})["error"].(map[string]any); errObj["code"] != sdk.ErrCodeUnsupportedAPIVersion {
		t.Errorf("bad api_version error = %v", errObj)
	}
	_, _ = io.WriteString(w, "{bad-json\n")
	var badJSON map[string]any
	if dec.Decode(&badJSON) != nil || badJSON["error"].(map[string]any)["code"] != sdk.ErrCodeInvalidParams {
		t.Errorf("invalid json response = %v", badJSON)
	}
	if shut := call(map[string]any{"api_version": 1, "id": id + 2, "method": "shutdown", "params": map[string]any{}}); shut["ok"] != true {
		t.Errorf("shutdown failed: %v", shut)
	}
}

func RunContract(t *testing.T, app any, meta sdk.AppMeta, manifestPath string, opts ...sdk.ServeOption) {
	t.Helper()
	mf := loadManifest(t, manifestPath)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- sdk.Serve(context.Background(), app, meta, inR, outW, opts...); _ = outW.Close() }()
	runProtocol(t, inW, outR, mf)
	_ = inW.Close()
	if err := <-done; err != nil {
		t.Fatalf("Serve error: %v", err)
	}
}

func RunBinaryContract(t *testing.T, binPath, manifestPath string) {
	t.Helper()
	mf := loadManifest(t, manifestPath)
	for _, args := range [][]string{{}, {"--stdio"}} {
		cmd := exec.Command(binPath, args...)
		stdin, err1 := cmd.StdinPipe()
		stdout, err2 := cmd.StdoutPipe()
		if err1 != nil || err2 != nil || cmd.Start() != nil {
			t.Fatalf("start %s %v failed", binPath, args)
		}
		runProtocol(t, stdin, stdout, mf)
		_ = stdin.Close()
		if err := cmd.Wait(); err != nil {
			t.Fatalf("binary %s %v error: %v", binPath, args, err)
		}
	}
}
