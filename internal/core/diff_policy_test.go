package core

import (
	"testing"
)

func TestMatchGlobHandlesWildcardsBasenamesAndDotDirs(t *testing.T) {
	trueCases := [][2]string{
		{"docs/guide/intro.md", "docs/**"},
		{"./docs/guide/intro.md", "docs/**"},
		{`docs\guide\intro.md`, "docs/**"},
		{"nested/page.mdx", "**/*.mdx"},
		{"README.md", "*.md"},
		{"a/b/file_test.py", "*_test.*"},
		{"src/a.py", "src/?.py"},
	}
	for _, tc := range trueCases {
		if !MatchGlob(tc[0], tc[1]) {
			t.Errorf("MatchGlob(%q, %q) = false, want true", tc[0], tc[1])
		}
	}

	falseCases := [][2]string{
		{".docs/run.py", "docs/**"},
		{"../docs/a.md", "docs/**"},
		{".github/workflows/ci.yml", "github/**"},
		{"src/ab.py", "src/?.py"},
	}
	for _, tc := range falseCases {
		if MatchGlob(tc[0], tc[1]) {
			t.Errorf("MatchGlob(%q, %q) = true, want false", tc[0], tc[1])
		}
	}
}

func TestParseUnifiedDiffRenamesCopiesUTF8AndHunkHeaders(t *testing.T) {
	diff := "" +
		"diff --git a/tests/old_test.py b/tests/new_test.py\n" +
		"similarity index 100%\n" +
		"rename from tests/old_test.py\n" +
		"rename to tests/new_test.py\n" +
		"diff --git a/core/a.py b/core/b.py\n" +
		"similarity index 80%\n" +
		"rename from core/a.py\n" +
		"rename to core/b.py\n" +
		"--- a/core/a.py\n" +
		"+++ b/core/b.py\n" +
		"@@ -1,2 +1,3 @@\n" +
		" keep\n" +
		"---old\n" +
		"+++new\n" +
		"+Привет\n" +
		"diff --git a/core/gone.py b/core/gone.py\n" +
		"deleted file mode 100644\n" +
		"--- a/core/gone.py\n" +
		"+++ /dev/null\n" +
		"@@ -1,2 +0,0 @@\n" +
		"-line1\n" +
		"-line2\n" +
		"diff --git \"a/docs/my file.md\" \"b/docs/my file.md\"\n" +
		"new file mode 100644\n" +
		"--- /dev/null\n" +
		"+++ \"b/docs/my file.md\"\n" +
		"@@ -0,0 +1 @@\n" +
		"+hello\n" +
		"diff --git a/src/orig.py b/src/copy.py\n" +
		"similarity index 100%\n" +
		"copy from src/orig.py\n" +
		"copy to src/copy.py"

	parsed := ParseUnifiedDiff(diff)
	if len(parsed) != 5 {
		t.Fatalf("len(ParseUnifiedDiff) = %d, want 5", len(parsed))
	}

	if parsed[0].Path != "tests/new_test.py" || parsed[0].PreviousPath == nil || *parsed[0].PreviousPath != "tests/old_test.py" || parsed[0].Status != "renamed" || parsed[0].Additions != 0 {
		t.Errorf("parsed[0] = %#v, want renamed tests/old_test.py -> tests/new_test.py with 0 additions", parsed[0])
	}

	wantBytes := len("++new") + len("Привет")
	if parsed[1].Path != "core/b.py" || parsed[1].PreviousPath == nil || *parsed[1].PreviousPath != "core/a.py" || parsed[1].Status != "renamed" {
		t.Errorf("parsed[1] identity = %#v, want renamed core/a.py -> core/b.py", parsed[1])
	}
	if parsed[1].Additions != 2 || parsed[1].Deletions != 1 || parsed[1].AddedBytes != wantBytes {
		t.Errorf("parsed[1] stats = (+%d -%d %dB), want (+2 -1 %dB)", parsed[1].Additions, parsed[1].Deletions, parsed[1].AddedBytes, wantBytes)
	}

	if parsed[2].Path != "core/gone.py" || parsed[2].Status != "removed" || parsed[2].Additions != 0 || parsed[2].Deletions != 2 {
		t.Errorf("parsed[2] = %#v, want removed core/gone.py (+0 -2)", parsed[2])
	}

	if parsed[3].Path != "docs/my file.md" || parsed[3].Status != "added" || parsed[3].AddedBytes != 5 {
		t.Errorf("parsed[3] = %#v, want added docs/my file.md 5B", parsed[3])
	}

	if parsed[4].Path != "src/copy.py" || parsed[4].PreviousPath == nil || *parsed[4].PreviousPath != "src/orig.py" || parsed[4].Status != "copied" {
		t.Errorf("parsed[4] = %#v, want copied src/orig.py -> src/copy.py", parsed[4])
	}
}

func TestParseUnifiedDiffSplitsOnlyOnLFAndHandlesEmpty(t *testing.T) {
	if got := ParseUnifiedDiff(""); len(got) != 0 {
		t.Fatalf("ParseUnifiedDiff(\"\") = %#v, want empty", got)
	}

	seps := []struct {
		name string
		sep  string
	}{
		{"form_feed", "\x0c"},
		{"line_sep", "\u2028"},
		{"lone_cr", "\r"},
	}
	for _, tc := range seps {
		t.Run(tc.name, func(t *testing.T) {
			line1 := "a" + tc.sep + "b"
			diff := "diff --git a/core/m.py b/core/m.py\n" +
				"new file mode 100644\n" +
				"--- /dev/null\n" +
				"+++ b/core/m.py\n" +
				"@@ -0,0 +1,3 @@\n" +
				"+" + line1 + "\n" +
				"+c\n" +
				"+d"
			parsed := ParseUnifiedDiff(diff)
			if len(parsed) != 1 {
				t.Fatalf("len(parsed) = %d, want 1", len(parsed))
			}
			wantBytes := len(line1) + len("c") + len("d")
			if parsed[0].Additions != 3 || parsed[0].AddedBytes != wantBytes {
				t.Errorf("got (+%d, %dB), want (+3, %dB)", parsed[0].Additions, parsed[0].AddedBytes, wantBytes)
			}
		})
	}

	crlfDiff := "diff --git a/core/crlf.py b/core/crlf.py\n" +
		"new file mode 100644\n" +
		"--- /dev/null\n" +
		"+++ b/core/crlf.py\n" +
		"@@ -0,0 +1,2 @@\n" +
		"+a\r\n" +
		"+b\r"
	crlfParsed := ParseUnifiedDiff(crlfDiff)
	if len(crlfParsed) != 1 || crlfParsed[0].Additions != 2 || crlfParsed[0].AddedBytes != 4 {
		t.Errorf("crlf parsed = %#v, want 1 file with 2 additions and 4 bytes", crlfParsed)
	}
}
