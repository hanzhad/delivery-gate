package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func TestWithHomeConfigLockConcurrentOptionAndSiblingWriters(t *testing.T) {
	homeDir := t.TempDir()
	s2InstallSubprocessGuard(t, homeDir, "s2-repo-guard", []string{"git clone"}, true)
	s2InstallSubprocessGuard(t, homeDir, "s2-sibling-guard", []string{"npm install"}, false)
	s2WriteHomeConfig(t, homeDir, map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"s2-repo-guard": map[string]any{"app": "s2-repo-guard", "enabled": true},
		},
	})

	const n = 8
	errs := make([]error, n*2)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = UpdateGlobalAppOptionList(context.Background(), GlobalOptionListUpdate{
				HomeDir:   homeDir,
				App:       "s2-repo-guard",
				OptionKey: "trusted_owners",
				AddValues: []string{fmt.Sprintf("github.com/owner-%d", idx)},
			})
		}(i)
		go func(idx int) {
			defer wg.Done()
			errs[n+idx] = withHomeConfigLock(context.Background(), homeDir, func() error {
				raw, err := loadHomeConfigRaw(homeDir)
				if err != nil {
					return err
				}
				appsMap, _ := raw["apps"].(map[string]any)
				if appsMap == nil {
					appsMap = map[string]any{}
					raw["apps"] = appsMap
				}
				appsMap[fmt.Sprintf("sibling-%d", idx)] = map[string]any{
					"app":     "s2-sibling-guard",
					"enabled": true,
				}
				_, _, err = SaveHomeConfig(homeDir, raw)
				return err
			})
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("goroutine %d failed: %v", i, err)
		}
	}

	raw := s2ReadHomeConfig(t, homeDir)
	appsMap, _ := raw["apps"].(map[string]any)
	for i := range n {
		key := fmt.Sprintf("sibling-%d", i)
		if _, ok := appsMap[key]; !ok {
			t.Fatalf("lost sibling update %q in %v", key, appsMap)
		}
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
