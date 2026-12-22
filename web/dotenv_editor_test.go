package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var (
	reDotenvExportU           = regexp.MustCompile(`export\s+const\s+U\s*=\s*\{[^}]*\benvEditor\b[^}]*\}`)
	reDotenvSetBadge          = regexp.MustCompile(`["']Set["']`)
	reDotenvMissingBadge      = regexp.MustCompile(`["']Missing["']`)
	reDotenvPasswordInput     = regexp.MustCompile(`type\s*:\s*["']password["']`)
	reDotenvSaveLabel         = regexp.MustCompile(`["']Save["']`)
	reDotenvRemoveLabel       = regexp.MustCompile(`["']Remove["']`)
	reDotenvAddKeyLabel       = regexp.MustCompile(`["']Add key["']`)
	reDotenvKeyPlaceholder    = regexp.MustCompile(`["']KEY["']|placeholder\s*:\s*["'][^"']*KEY[^"']*["']`)
	reDotenvHTTPPut           = regexp.MustCompile(`method\s*:\s*["']PUT["']`)
	reDotenvAPISaveURL        = regexp.MustCompile(`ctx\.api\(\s*saveUrl\b`)
	reDotenvSetPayload        = regexp.MustCompile(`\bset\s*:`)
	reDotenvUnsetPayload      = regexp.MustCompile(`\bunset\s*:`)
	reDotenvConfirmOwnerTrue  = regexp.MustCompile(`confirm_owner\s*:\s*true`)
	reDotenvConfirmOwnerGuard = regexp.MustCompile(`ctx\.confirmOwner\(`)
	reDotenvProjectSaveURL    = regexp.MustCompile("saveUrl\\s*:\\s*`(?:/api/v1/projects/\\$\\{(?:U\\.enc\\(slug\\)|e)\\}/env|\\$\\{p\\}/env)`")
)

func extractEnvEditorBlock(t *testing.T, appJS string) string {
	t.Helper()
	start := strings.Index(appJS, "function envEditor(")
	if start < 0 {
		t.Fatalf("web/dist/app.js missing function envEditor(")
	}
	block := appJS[start:]
	end := len(block)
	for _, marker := range []string{"\nfunction ", "\nexport const U"} {
		if idx := strings.Index(block[1:], marker); idx > 0 && idx+1 < end {
			end = idx + 1
		}
	}
	return block[:end]
}

func TestEnvEditorExportedOnU(t *testing.T) {
	appJS := readDistFile(t, "app.js")
	envBlock := extractEnvEditorBlock(t, appJS)

	if !reDotenvExportU.MatchString(appJS) {
		t.Errorf("web/dist/app.js must export envEditor on U")
	}
	if strings.Contains(envBlock, "innerHTML") {
		t.Errorf("web/dist/app.js envEditor must not use innerHTML")
	}
	if m := reJSInlineStyle.FindString(envBlock); m != "" {
		t.Errorf("web/dist/app.js envEditor must not use inline style %q", m)
	}
}

func TestEnvEditorRendersKeyBadgesAndPasswordInputs(t *testing.T) {
	appJS := readDistFile(t, "app.js")
	envBlock := extractEnvEditorBlock(t, appJS)

	if !reDotenvSetBadge.MatchString(envBlock) {
		t.Errorf(`web/dist/app.js envEditor must render "Set" badge for present keys`)
	}
	if !reDotenvMissingBadge.MatchString(envBlock) {
		t.Errorf(`web/dist/app.js envEditor must render "Missing" badge for missing keys`)
	}
	if !strings.Contains(envBlock, "bdg(") && !strings.Contains(envBlock, "Badge(") {
		t.Errorf("web/dist/app.js envEditor must render key status using bdg() or Badge()")
	}
	if !reDotenvPasswordInput.MatchString(envBlock) {
		t.Errorf(`web/dist/app.js envEditor must use type: "password" input fields for secret values`)
	}
}

func TestEnvEditorSaveAndRemoveActions(t *testing.T) {
	appJS := readDistFile(t, "app.js")
	envBlock := extractEnvEditorBlock(t, appJS)

	if !reDotenvSaveLabel.MatchString(envBlock) {
		t.Errorf(`web/dist/app.js envEditor must render a "Save" action`)
	}
	if !reDotenvRemoveLabel.MatchString(envBlock) {
		t.Errorf(`web/dist/app.js envEditor must render a "Remove" action`)
	}
	if !reDotenvHTTPPut.MatchString(envBlock) {
		t.Errorf(`web/dist/app.js envEditor must send HTTP PUT requests`)
	}
	if !reDotenvAPISaveURL.MatchString(envBlock) {
		t.Errorf("web/dist/app.js envEditor must call ctx.api(saveUrl, ...) for writes")
	}
	if !reDotenvSetPayload.MatchString(envBlock) {
		t.Errorf("web/dist/app.js envEditor Save action must send { set: ..., confirm_owner: true }")
	}
	if !reDotenvUnsetPayload.MatchString(envBlock) {
		t.Errorf("web/dist/app.js envEditor Remove action must send { unset: [...], confirm_owner: true }")
	}
	if !reDotenvConfirmOwnerTrue.MatchString(envBlock) {
		t.Errorf("web/dist/app.js envEditor must send confirm_owner: true on Save and Remove")
	}
	if !reDotenvConfirmOwnerGuard.MatchString(envBlock) {
		t.Errorf("web/dist/app.js envEditor Remove action must be guarded by ctx.confirmOwner(...)")
	}
	if !strings.Contains(envBlock, "onSaved") {
		t.Errorf("web/dist/app.js envEditor must invoke onSaved callback after saving")
	}
}

func TestEnvEditorAddKeyForm(t *testing.T) {
	appJS := readDistFile(t, "app.js")
	envBlock := extractEnvEditorBlock(t, appJS)

	if !reDotenvAddKeyLabel.MatchString(envBlock) {
		t.Errorf(`web/dist/app.js envEditor must render an "Add key" form`)
	}
	if !reDotenvKeyPlaceholder.MatchString(envBlock) {
		t.Errorf(`web/dist/app.js envEditor "Add key" form must include a KEY input field`)
	}
	if !reDotenvPasswordInput.MatchString(envBlock) {
		t.Errorf(`web/dist/app.js envEditor "Add key" form must include a password value input`)
	}
}

func TestProjectsScreenWiresEnvEditor(t *testing.T) {
	src := readDistFile(t, "screens/projects.js")

	if !strings.Contains(src, "U.envEditor(") {
		t.Errorf("web/dist/screens/projects.js must wire U.envEditor(...) into the project dotenv keys strip")
	}
	if !reDotenvProjectSaveURL.MatchString(src) {
		t.Errorf("web/dist/screens/projects.js must pass saveUrl `/api/v1/projects/${U.enc(slug)}/env` to U.envEditor")
	}

	envStripIdx := strings.Index(src, "function envStrip(")
	if envStripIdx < 0 {
		t.Fatalf("web/dist/screens/projects.js missing function envStrip(")
	}
	envStripEnd := strings.Index(src[envStripIdx+1:], "\nfunction ")
	envStripBlock := src[envStripIdx:]
	if envStripEnd > 0 {
		envStripBlock = envStripBlock[:envStripEnd+1]
	}
	if !strings.Contains(envStripBlock, "U.envEditor(") {
		t.Errorf("web/dist/screens/projects.js envStrip must render U.envEditor(...)")
	}
	if !strings.Contains(envStripBlock, "onSaved") {
		t.Errorf("web/dist/screens/projects.js envStrip must wire onSaved callback into U.envEditor")
	}

	cfgIdx := strings.Index(src, `if (curKey === "__config__")`)
	if cfgIdx < 0 {
		t.Fatalf(`web/dist/screens/projects.js missing if (curKey === "__config__") branch`)
	}
	cfgEnd := strings.Index(src[cfgIdx:], "const item = resolveItem(curKey)")
	if cfgEnd < 0 {
		t.Fatalf("web/dist/screens/projects.js missing resolveItem(curKey) after __config__ branch")
	}
	cfgBlock := src[cfgIdx : cfgIdx+cfgEnd]
	if !strings.Contains(cfgBlock, "envStrip(") || !strings.Contains(cfgBlock, "env_status") {
		t.Errorf("web/dist/screens/projects.js __config__ view must pass env_status into envStrip")
	}
	if !strings.Contains(cfgBlock, "cache.ins.delete(slug)") || !strings.Contains(cfgBlock, "reload()") {
		t.Errorf("web/dist/screens/projects.js __config__ view must refresh project state (cache.ins.delete + reload) on save")
	}
	if strings.Contains(src, "innerHTML") || reJSInlineStyle.MatchString(src) {
		t.Errorf("web/dist/screens/projects.js must not use innerHTML or inline styles")
	}
	if primCount := len(rePrimaryCTA.FindAllString(src, -1)); primCount > 3 {
		t.Errorf("web/dist/screens/projects.js defines %d primary CTAs, want <= 3", primCount)
	}
}
