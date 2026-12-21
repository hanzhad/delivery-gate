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
