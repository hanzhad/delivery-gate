package runtime

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteManagedRuleFileAtomicReplacesFileWithoutLeftovers(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "dg-atomic-app.md")
	marker := ManagedMarker("atomic-app")
	bodyV1 := marker + "\n\n# Rule v1\n"
	bodyV2 := marker + "\n\n# Rule v2 updated\n"

	if err := writeManagedRuleFile(target, marker, bodyV1); err != nil {
		t.Fatalf("initial writeManagedRuleFile: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile(v1): %v", err)
	}
	if string(got) != bodyV1 {
		t.Fatalf("v1 content = %q, want %q", string(got), bodyV1)
	}
	before, err := os.Stat(target)
	if err != nil {
		t.Fatalf("Stat(v1): %v", err)
	}

	if err := writeManagedRuleFile(target, marker, bodyV2); err != nil {
		t.Fatalf("update writeManagedRuleFile: %v", err)
	}
	got, err = os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile(v2): %v", err)
	}
	if string(got) != bodyV2 {
		t.Fatalf("v2 content = %q, want %q", string(got), bodyV2)
	}
	after, err := os.Stat(target)
	if err != nil {
		t.Fatalf("Stat(v2): %v", err)
	}
	if os.SameFile(before, after) {
		t.Fatalf("expected atomic temp-file + rename to replace inode, but os.SameFile(before, after) was true")
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "dg-atomic-app.md" {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("expected no leftover temp files in %s, got %v", dir, names)
	}
}

func TestWriteManagedRuleFilePreservesOriginalOnReject(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "dg-unmanaged.md")
	original := "# user-owned rule\n"
	if err := os.WriteFile(target, []byte(original), 0o600); err != nil {
		t.Fatalf("seed unmanaged file: %v", err)
	}

	err := writeManagedRuleFile(target, ManagedMarker("atomic-app"), ManagedMarker("atomic-app")+"\n# overwrite\n")
	var te *TrustError
	if !errors.As(err, &te) || te.Code != "TAMPER_DETECTED" {
		t.Fatalf("expected TAMPER_DETECTED, got %v", err)
	}

	got, rErr := os.ReadFile(target)
	if rErr != nil {
		t.Fatalf("ReadFile after reject: %v", rErr)
	}
	if string(got) != original {
		t.Fatalf("original file mutated: got %q, want %q", string(got), original)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "dg-unmanaged.md" {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("expected no leftover temp files after reject, got %v", names)
	}
}