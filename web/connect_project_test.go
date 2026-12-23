package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var (
	reConnectConfirmOwner = regexp.MustCompile(`confirm_owner\s*:\s*true`)
	reConnectInlineStyle  = regexp.MustCompile(`\bstyle\s*:|\.style\b`)
)

func TestConnectProjectScreenContract(t *testing.T) {
	src := readDistFile(t, "screens/projects.js")

	if !strings.Contains(src, "/api/v1/projects/pick") {
		t.Errorf("web/dist/screens/projects.js must call /api/v1/projects/pick")
	}
	if !strings.Contains(src, "/api/v1/projects/init") {
		t.Errorf("web/dist/screens/projects.js must call /api/v1/projects/init")
	}
	if !reConnectConfirmOwner.MatchString(src) {
		t.Errorf("web/dist/screens/projects.js must pass confirm_owner: true")
	}
	if !strings.Contains(src, "pick_directory") {
		t.Errorf("web/dist/screens/projects.js must check pick_directory capability")
	}
	if !strings.Contains(src, "delivery-gate init") {
		t.Errorf("web/dist/screens/projects.js must retain browser fallback snippet with delivery-gate init")
	}
	if issues := lintWebFile("screens/projects.js", src); len(issues) > 0 {
		t.Errorf("lintWebFile(screens/projects.js) reported issues: %v", issues)
	}
	if strings.Contains(src, "innerHTML") {
		t.Errorf("web/dist/screens/projects.js must not use innerHTML")
	}
	if reConnectInlineStyle.MatchString(src) {
		t.Errorf("web/dist/screens/projects.js must not use inline style properties")
	}
}

func TestAppJSCachesCapabilities(t *testing.T) {
	src := readDistFile(t, "app.js")

	if !strings.Contains(src, "capabilities") {
		t.Errorf("web/dist/app.js must cache capabilities from /api/v1/health")
	}
	if !strings.Contains(src, "getCapabilities") {
		t.Errorf("web/dist/app.js must expose getCapabilities")
	}
}
