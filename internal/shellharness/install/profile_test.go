package install

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProfileMarkersPreserveLineEndingsAndBOM(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{name: "lf", data: []byte("export FOO=bar\nexport BAZ=qux\n")},
		{name: "crlf", data: []byte("export FOO=bar\r\nexport BAZ=qux\r\n")},
		{name: "utf8_bom_crlf", data: append([]byte{0xEF, 0xBB, 0xBF}, []byte("export FOO=bar\r\n")...)},
		{name: "no_trailing_newline", data: []byte("export FOO=bar")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mgr, _, userHome := newTestManager(t)
			prof := filepath.Join(userHome, ".bashrc")
			if err := os.WriteFile(prof, tc.data, 0o600); err != nil {
				t.Fatalf("write profile: %v", err)
			}
			mgr.ProfileTargets = []string{prof}

			if _, err := mgr.Install(InstallOptions{ConfirmOwner: true}); err != nil {
				t.Fatalf("Install: %v", err)
			}
			modified, err := os.ReadFile(prof)
			if err != nil {
				t.Fatalf("read modified profile: %v", err)
			}
			if !bytes.Contains(modified, []byte(MarkerBegin)) || !bytes.Contains(modified, []byte(MarkerEnd)) {
				t.Fatalf("missing markers in profile: %q", modified)
			}
			if bytes.HasPrefix(tc.data, []byte{0xEF, 0xBB, 0xBF}) && !bytes.HasPrefix(modified, []byte{0xEF, 0xBB, 0xBF}) {
				t.Fatalf("UTF-8 BOM lost during Install")
			}

			if err := mgr.Uninstall(); err != nil {
				t.Fatalf("Uninstall: %v", err)
			}
			restored, err := os.ReadFile(prof)
			if err != nil {
				t.Fatalf("read restored profile: %v", err)
			}
			if !bytes.Equal(restored, tc.data) {
				t.Fatalf("byte-for-byte mismatch after Uninstall:\ngot:  %q\nwant: %q", restored, tc.data)
			}
		})
	}
}

func TestProfileSymlinkInsideHome(t *testing.T) {
	mgr, _, userHome := newTestManager(t)
	realProfile := filepath.Join(userHome, "dotfiles", "profile")
	if err := os.MkdirAll(filepath.Dir(realProfile), 0o700); err != nil {
		t.Fatalf("mkdir dotfiles: %v", err)
	}
	orig := []byte("export TEST_ENV=1\n")
	if err := os.WriteFile(realProfile, orig, 0o600); err != nil {
		t.Fatalf("write real profile: %v", err)
	}
	linkPath := filepath.Join(userHome, ".profile")
	if err := os.Symlink(realProfile, linkPath); err != nil {
		t.Fatalf("symlink profile: %v", err)
	}
	mgr.ProfileTargets = []string{linkPath}

	if _, err := mgr.Install(InstallOptions{ConfirmOwner: true}); err != nil {
		t.Fatalf("Install with symlink: %v", err)
	}
	if _, err := os.Lstat(linkPath); err != nil {
		t.Fatalf("lstat symlink: %v", err)
	}
	if err := mgr.Uninstall(); err != nil {
		t.Fatalf("Uninstall with symlink: %v", err)
	}
	got, err := os.ReadFile(realProfile)
	if err != nil {
		t.Fatalf("read real profile: %v", err)
	}
	if !bytes.Equal(got, orig) {
		t.Fatalf("symlink target mismatch:\ngot:  %q\nwant: %q", got, orig)
	}
}

func TestProfileCorruptMarkersRefusedBeforeWrite(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{name: "duplicate_begin", body: MarkerBegin + "\nfoo\n" + MarkerBegin + "\n" + MarkerEnd + "\n"},
		{name: "unclosed_begin", body: "export A=1\n" + MarkerBegin + "\nexport PATH=x\n"},
		{name: "orphan_end", body: "export A=1\n" + MarkerEnd + "\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mgr, _, userHome := newTestManager(t)
			prof := filepath.Join(userHome, ".zshrc")
			if err := os.WriteFile(prof, []byte(tc.body), 0o600); err != nil {
				t.Fatalf("write profile: %v", err)
			}
			mgr.ProfileTargets = []string{prof}

			_, err := mgr.Install(InstallOptions{ConfirmOwner: true})
			assertInstallErrCode(t, err, ErrProfileMarkerCorrupt)

			after, readErr := os.ReadFile(prof)
			if readErr != nil {
				t.Fatalf("read profile: %v", readErr)
			}
			if string(after) != tc.body {
				t.Fatalf("corrupt profile must not be modified:\ngot:  %q\nwant: %q", after, tc.body)
			}
		})
	}
}

func TestToMSYSPathAndGitBashProfileBlock(t *testing.T) {
	got := ToMSYSPath(`C:\Users\user\.delivery-gate\shims`)
	if got != "/c/Users/user/.delivery-gate/shims" {
		t.Fatalf("ToMSYSPath = %q, want /c/Users/user/.delivery-gate/shims", got)
	}
	if gotD := ToMSYSPath(`D:\work\shims`); gotD != "/d/work/shims" {
		t.Fatalf("ToMSYSPath(D:) = %q, want /d/work/shims", gotD)
	}

	mgr, _, userHome := newTestManager(t)
	mgr.GOOS = "windows"
	gbProfile := filepath.Join(userHome, ".bash_profile")
	orig := []byte("# git bash\n")
	if err := os.WriteFile(gbProfile, orig, 0o600); err != nil {
		t.Fatalf("write git bash profile: %v", err)
	}
	mgr.ProfileTargets = nil
	mgr.GitBashProfiles = []string{gbProfile}

	if _, err := mgr.Install(InstallOptions{ConfirmOwner: true, NoUserPath: true}); err != nil {
		t.Fatalf("Install git bash profile: %v", err)
	}
	updated, err := os.ReadFile(gbProfile)
	if err != nil {
		t.Fatalf("read git bash profile: %v", err)
	}
	if !strings.Contains(string(updated), MarkerBegin) || !strings.Contains(string(updated), "shims") {
		t.Fatalf("expected managed shims block in git bash profile, got %q", updated)
	}
	if err := mgr.Uninstall(); err != nil {
		t.Fatalf("Uninstall git bash profile: %v", err)
	}
	restored, err := os.ReadFile(gbProfile)
	if err != nil {
		t.Fatalf("read restored git bash profile: %v", err)
	}
	if !bytes.Equal(restored, orig) {
		t.Fatalf("git bash profile mismatch after Uninstall:\ngot:  %q\nwant: %q", restored, orig)
	}
}