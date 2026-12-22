package install

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

type memPathStore struct {
	vals  map[string]string
	types map[string]string
}

func newMemPathStore() *memPathStore {
	return &memPathStore{
		vals:  map[string]string{"hkcu": `%USERPROFILE%\bin`, "hklm": `C:\Windows\System32`},
		types: map[string]string{"hkcu": "REG_EXPAND_SZ", "hklm": "REG_EXPAND_SZ"},
	}
}

func (s *memPathStore) Read(scope string) (string, string, error) {
	return s.vals[scope], s.types[scope], nil
}

func (s *memPathStore) Write(scope, value, valueType string) error {
	s.vals[scope] = value
	s.types[scope] = valueType
	return nil
}

func TestFaultInjectionLIFORollback(t *testing.T) {
	steps := []string{"shims", "profile", "hkcu", "hklm", "manifest"}
	for _, failStep := range steps {
		t.Run("fail_"+failStep, func(t *testing.T) {
			mgr, home, userHome := newTestManager(t)
			mgr.GOOS = "windows"
			prof := filepath.Join(userHome, ".profile")
			origProf := []byte("export ORIG=1\n")
			if err := os.WriteFile(prof, origProf, 0o600); err != nil {
				t.Fatalf("write profile: %v", err)
			}
			store := newMemPathStore()
			origHKCU := store.vals["hkcu"]
			origHKLM := store.vals["hklm"]
			mgr.ProfileTargets = []string{prof}
			mgr.PathStore = store
			mgr.Faults = &FaultInjector{FailStep: failStep}

			_, err := mgr.Install(InstallOptions{ConfirmOwner: true, SystemPath: true})
			if err == nil {
				t.Fatalf("expected injected error at step %q", failStep)
			}

			gotProf, rErr := os.ReadFile(prof)
			if rErr != nil {
				t.Fatalf("read profile after rollback: %v", rErr)
			}
			if !bytes.Equal(gotProf, origProf) {
				t.Fatalf("profile not rolled back at %s:\ngot:  %q\nwant: %q", failStep, gotProf, origProf)
			}
			if store.vals["hkcu"] != origHKCU {
				t.Fatalf("HKCU not rolled back at %s: got %q want %q", failStep, store.vals["hkcu"], origHKCU)
			}
			if store.vals["hklm"] != origHKLM {
				t.Fatalf("HKLM not rolled back at %s: got %q want %q", failStep, store.vals["hklm"], origHKLM)
			}
			if _, statErr := os.Stat(filepath.Join(home, "shell-harness.json")); !os.IsNotExist(statErr) {
				t.Fatalf("manifest must not remain after clean rollback at %s", failStep)
			}
		})
	}
}

func TestPartialRollbackPersistedWhenCleanupBlocked(t *testing.T) {
	mgr, home, userHome := newTestManager(t)
	mgr.GOOS = "windows"
	prof := filepath.Join(userHome, ".profile")
	if err := os.WriteFile(prof, []byte("export ORIG=1\n"), 0o600); err != nil {
		t.Fatalf("write profile: %v", err)
	}
	store := newMemPathStore()
	mgr.ProfileTargets = []string{prof}
	mgr.PathStore = store
	mgr.Faults = &FaultInjector{
		FailStep:        "manifest",
		FailRemoveShim:  "git",
		FailRemoveScope: "hklm",
	}

	_, err := mgr.Install(InstallOptions{ConfirmOwner: true, SystemPath: true})
	if err == nil {
		t.Fatalf("expected error on partial rollback")
	}
	var ie *Error
	if !errors.As(err, &ie) || ie.Code != ErrRollbackPartial {
		t.Fatalf("expected %s, got %v", ErrRollbackPartial, err)
	}

	raw, readErr := os.ReadFile(filepath.Join(home, "shell-harness.json"))
	if readErr != nil {
		t.Fatalf("expected partial_rollback manifest on disk: %v", readErr)
	}
	var mf Manifest
	if err := json.Unmarshal(raw, &mf); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if mf.State != StatePartialRollback {
		t.Fatalf("manifest state = %q, want %q", mf.State, StatePartialRollback)
	}

	// Clearing faults allows Uninstall to finish cleanup.
	mgr.Faults = nil
	if err := mgr.Uninstall(); err != nil {
		t.Fatalf("Uninstall after partial_rollback: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(home, "shell-harness.json")); !os.IsNotExist(statErr) {
		t.Fatalf("manifest should be removed after completing Uninstall")
	}
}

func TestWindowsShadowedBySystemPathProbe(t *testing.T) {
	mgr, _, _ := newTestManager(t)
	mgr.GOOS = "windows"
	mgr.PathStore = newMemPathStore()
	sysDir := t.TempDir()
	fakeGit := filepath.Join(sysDir, "git.exe")
	if err := os.WriteFile(fakeGit, []byte("native"), 0o755); err != nil {
		t.Fatalf("write fake git.exe: %v", err)
	}
	mgr.SystemPathEntries = func() []string { return []string{sysDir} }

	mf, err := mgr.Install(InstallOptions{ConfirmOwner: true})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if !slices.Contains(mf.Warnings, WarnShadowedBySystemPath) {
		t.Fatalf("expected %s in manifest warnings, got %#v", WarnShadowedBySystemPath, mf.Warnings)
	}
	st, err := mgr.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !st.Shadowed || !slices.Contains(st.Warnings, WarnShadowedBySystemPath) {
		t.Fatalf("expected Shadowed=true and %s warning, got %#v", WarnShadowedBySystemPath, st)
	}
}