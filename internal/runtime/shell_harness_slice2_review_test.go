package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func TestWithHomeConfigLockBlocksRealConfigSetGlobalAndPreservesUpdates(t *testing.T) {
	homeDir := t.TempDir()
	s2InstallSubprocessGuard(t, homeDir, "s2-repo-guard", []string{"git clone"}, true)
	s2InstallSubprocessGuard(t, homeDir, "s2-sibling-guard", []string{"npm install"}, false)
	s2WriteHomeConfig(t, homeDir, map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"s2-repo-guard": map[string]any{"app": "s2-repo-guard", "enabled": true},
		},
	})

	payloadBytes, err := json.Marshal(map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"s2-repo-guard":    map[string]any{"app": "s2-repo-guard", "enabled": true},
			"s2-sibling-guard": map[string]any{"app": "s2-sibling-guard", "enabled": true},
		},
	})
	if err != nil {
		t.Fatalf("marshal config payload: %v", err)
	}

	lockPath := filepath.Join(homeDir, ".config.json.lock")
	if err := os.WriteFile(lockPath, []byte("held"), 0o600); err != nil {
		t.Fatalf("create lockfile: %v", err)
	}

	// Real production writer runConfigSub must honor .config.json.lock.
	timeoutCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	cli := (&CLIContext{
		Env:   s2Env(homeDir),
		Cwd:   t.TempDir(),
		Stdin: strings.NewReader(string(payloadBytes)),
	}).normalized()
	if _, _, err := runConfigSub(timeoutCtx, cli, []string{"set", "--global", "--stdin-json"}); err == nil {
		t.Fatalf("expected runConfigSub config set --global to block on .config.json.lock")
	} else {
		var te *TrustError
		if !errors.As(err, &te) || te.Code != "BLOCKED_INFRA" {
			t.Fatalf("runConfigSub lock error = %v, want BLOCKED_INFRA", err)
		}
	}
	rawDuring := s2ReadHomeConfig(t, homeDir)
	if apps, _ := rawDuring["apps"].(map[string]any); apps["s2-sibling-guard"] != nil {
		t.Fatalf("runConfigSub bypassed .config.json.lock and wrote s2-sibling-guard: %v", apps)
	}

	// Once lock is released, runConfigSub completes and concurrent option updates preserve both.
	doneCh := make(chan error, 1)
	go func() {
		wCLI := (&CLIContext{
			Env:   s2Env(homeDir),
			Cwd:   t.TempDir(),
			Stdin: strings.NewReader(string(payloadBytes)),
		}).normalized()
		_, _, wErr := runConfigSub(context.Background(), wCLI, []string{"set", "--global", "--stdin-json"})
		doneCh <- wErr
	}()
	time.Sleep(80 * time.Millisecond)
	if apps, _ := s2ReadHomeConfig(t, homeDir)["apps"].(map[string]any); apps["s2-sibling-guard"] != nil {
		_ = os.Remove(lockPath)
		t.Fatalf("runConfigSub wrote config.json while .config.json.lock was held: %v", apps)
	}
	if err := os.Remove(lockPath); err != nil {
		t.Fatalf("remove lockfile: %v", err)
	}
	if err := <-doneCh; err != nil {
		t.Fatalf("runConfigSub after lock release failed: %v", err)
	}

	const n = 4
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = UpdateGlobalAppOptionList(context.Background(), GlobalOptionListUpdate{
				HomeDir:   homeDir,
				App:       "s2-repo-guard",
				OptionKey: "trusted_owners",
				AddValues: []string{fmt.Sprintf("github.com/owner-%d", idx)},
			})
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("UpdateGlobalAppOptionList %d failed: %v", i, err)
		}
	}

	raw := s2ReadHomeConfig(t, homeDir)
	appsMap, _ := raw["apps"].(map[string]any)
	if _, ok := appsMap["s2-sibling-guard"]; !ok {
		t.Fatalf("lost s2-sibling-guard from runConfigSub: %v", appsMap)
	}
	_, gCfg, err := ResolveGlobalConfig(homeDir, nil)
	if err != nil {
		t.Fatalf("ResolveGlobalConfig: %v", err)
	}
	var owners []string
	for _, b := range gCfg.Apps {
		if b.App == "s2-repo-guard" {
			for _, v := range b.Options["trusted_owners"].([]any) {
				owners = append(owners, fmt.Sprint(v))
			}
		}
	}
	for i := range n {
		want := fmt.Sprintf("github.com/owner-%d", i)
		if !slices.Contains(owners, want) {
			t.Fatalf("lost option update %q in %v", want, owners)
		}
	}
}

func TestRunInstalledAppActionStateDirFallbackIgnoresProcessEnv(t *testing.T) {
	homeDir := t.TempDir()
	captureFile := filepath.Join(t.TempDir(), "action-req.json")
	t.Setenv("PR_GATE_STATE_DIR", filepath.Join(t.TempDir(), "leaked-state"))
	t.Setenv("DG_S2_MODE", "action-echo")
	t.Setenv("DG_S2_CAPTURE_FILE", captureFile)

	s2InstallSubprocessGuard(t, homeDir, "s2-state-guard", []string{"git clone"}, true)
	s2WriteHomeConfig(t, homeDir, map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"s2-state-guard": map[string]any{"app": "s2-state-guard", "enabled": true},
		},
	})

	_, err := RunInstalledAppAction(context.Background(), AppActionRequest{
		HomeDir:    homeDir,
		App:        "s2-state-guard",
		Action:     "clone",
		Args:       []string{"https://example.com/acme/repo.git"},
		Cwd:        t.TempDir(),
		Env:        RuntimeEnv{},
		GlobalOnly: false,
	})
	if err != nil {
		t.Fatalf("RunInstalledAppAction: %v", err)
	}

	rawReq, err := os.ReadFile(captureFile)
	if err != nil {
		t.Fatalf("read capture file: %v", err)
	}
	var req map[string]any
	if err := json.Unmarshal(rawReq, &req); err != nil {
		t.Fatalf("unmarshal capture file: %v", err)
	}
	params, _ := req["params"].(map[string]any)
	ev, _ := params["event"].(map[string]any)
	wantState := filepath.Join(homeDir, "state")
	if got := fmt.Sprint(ev["state_dir"]); got != wantState {
		t.Fatalf("event.state_dir = %q, want %q", got, wantState)
	}
}
