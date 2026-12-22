package web_test

import (
	"strings"
	"testing"
)

func TestUpdatesCompactEngineHeaderContract(t *testing.T) {
	src := readDistFile(t, "screens/updates.js")

	if strings.Contains(src, `U.crd("Engine",`) {
		t.Errorf(`web/dist/screens/updates.js must not render standalone U.crd("Engine", ...) card; move Engine status into header`)
	}

	start := strings.Index(src, "U.set(header,")
	if start < 0 {
		t.Fatalf("web/dist/screens/updates.js missing U.set(header, ...) call")
	}
	rest := src[start:]
	end := strings.Index(rest, ");\n")
	if end < 0 {
		t.Fatalf("web/dist/screens/updates.js could not locate end of U.set(header, ...) block")
	}
	headerBlock := rest[:end]

	for _, token := range []string{"current_version", "update_available", "platform"} {
		if !strings.Contains(headerBlock, token) {
			t.Errorf("web/dist/screens/updates.js U.set(header, ...) block missing required Engine token %q", token)
		}
	}

	if primCount := len(rePrimaryCTA.FindAllString(src, -1)); primCount > 1 {
		t.Errorf("web/dist/screens/updates.js defines %d primary CTAs, want <= 1", primCount)
	}
	if m := reNullInReplaceChildren.FindString(src); m != "" {
		t.Errorf("web/dist/screens/updates.js passes nullable ternary directly to replaceChildren (renders literal 'null'): %s", m)
	}
}
