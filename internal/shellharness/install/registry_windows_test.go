//go:build windows

package install

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestWindowsRegistryPathPreservesExpandSZ(t *testing.T) {
	subKey := fmt.Sprintf(`Software\delivery-gate-test-%d`, time.Now().UnixNano())
	store, err := NewWindowsRegistryPathStore(subKey)
	if err != nil {
		t.Fatalf("NewWindowsRegistryPathStore: %v", err)
	}
	t.Cleanup(func() { _ = store.DeleteTestKey() })

	origVal := `%USERPROFILE%\bin;C:\Windows\System32`
	if err := store.Write("hkcu", origVal, "REG_EXPAND_SZ"); err != nil {
		t.Fatalf("seed REG_EXPAND_SZ: %v", err)
	}

	mgr, _, _ := newTestManager(t)
	mgr.GOOS = "windows"
	mgr.PathStore = store
	if _, err := mgr.Install(InstallOptions{ConfirmOwner: true, NoProfile: true}); err != nil {
		t.Fatalf("Install: %v", err)
	}

	gotVal, gotType, err := store.Read("hkcu")
	if err != nil {
		t.Fatalf("Read after Install: %v", err)
	}
	if gotType != "REG_EXPAND_SZ" {
		t.Fatalf("value type after Install = %q, want REG_EXPAND_SZ", gotType)
	}
	if !strings.Contains(gotVal, "shims") {
		t.Fatalf("expected shims dir in Path after Install, got %q", gotVal)
	}

	if err := mgr.Uninstall(); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	afterVal, afterType, err := store.Read("hkcu")
	if err != nil {
		t.Fatalf("Read after Uninstall: %v", err)
	}
	if afterType != "REG_EXPAND_SZ" {
		t.Fatalf("value type after Uninstall = %q, want REG_EXPAND_SZ", afterType)
	}
	if afterVal != origVal {
		t.Fatalf("Path after Uninstall = %q, want %q", afterVal, origVal)
	}
}