package web_test

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/web"
)

var (
	reDG4ExportSymbol        = regexp.MustCompile(`export\s+(?:function|const)\s+[A-Za-z_][A-Za-z0-9_]*`)
	reDG4UnsafeDOMOrScript   = regexp.MustCompile(`(?i)(\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b|<script\b|\bjavascript:|\beval\s*\(|\bnew\s+Function\s*\(|\bon(?:click|error|load|input|change|submit)\s*=)`)
	reDG4PasswordInput       = regexp.MustCompile(`type\s*:\s*["']password["']`)
	reDG4ClearInputValue     = regexp.MustCompile(`\.value\s*=\s*["']["']`)
	reDG4HTTPPut             = regexp.MustCompile(`method\s*:\s*["']PUT["']`)
	reDG4APICall             = regexp.MustCompile(`ctx\.api\s*\(`)
	reDG4SetPayload          = regexp.MustCompile(`\bset\s*:`)
	reDG4UnsetPayload        = regexp.MustCompile(`\bunset\s*:`)
	reDG4ConfirmOwnerTrue    = regexp.MustCompile(`confirm_owner\s*:\s*true`)
	reDG4ConfirmOwnerGuard   = regexp.MustCompile(`ctx\.confirmOwner\s*\(`)
	reDG4SetBadge            = regexp.MustCompile(`(?i)["']Set["']`)
	reDG4MissingBadge        = regexp.MustCompile(`(?i)["']Missing["']`)
	reDG4SourceField         = regexp.MustCompile(`\.source\b`)
	reDG4AppAttribution      = regexp.MustCompile(`\.(?:app|apps)\b`)
	reDG4PrefillKeys         = regexp.MustCompile(`(?i)\b(?:prefill|missing|highlight|focus|initial|required)[A-Za-z0-9_]*Keys\b|\bprefill\b`)
	reDG4EnvManagerImport    = regexp.MustCompile(`import\s*\{[^}]+\}\s*from\s*["']\.\./env-manager\.js["']`)
	reDG4GlobalEnvURL        = regexp.MustCompile(`["'\x60]/api/v1/global/env["'\x60]`)
	reDG4ProjectEnvURL       = regexp.MustCompile(`["'\x60](?:/api/v1/projects/\$\{[^}]+\}/env|\$\{p\}/env)["'\x60]`)
	reDG4MissingEnvKeysCheck = regexp.MustCompile(`missing_env_keys`)
	reDG4ConfigureEnvCTA     = regexp.MustCompile(`["']Configure \.env["']`)
	reDG4ToggleRespCapture   = regexp.MustCompile(`(?:const|let)\s+[A-Za-z_][A-Za-z0-9_]*\s*=\s*await\s+ctx\.api\s*\(`)
)

func dg4ReadEmbedded(t *testing.T, rel string) string {
	t.Helper()
	b, err := fs.ReadFile(web.DistFS(), rel)
	if err != nil {
		t.Fatalf("web.DistFS() missing %q: %v", rel, err)
	}
	return string(b)
}

func dg4ExtractFunction(t *testing.T, src, sig string) string {
	t.Helper()
	start := strings.Index(src, sig)
	if start < 0 {
		t.Fatalf("source missing %q", sig)
	}
	block := src[start:]
	end := len(block)
	for _, marker := range []string{"\nfunction ", "\nasync function ", "\nexport function ", "\nconst "} {
		if idx := strings.Index(block[1:], marker); idx > 0 && idx+1 < end {
			end = idx + 1
		}
	}
	return block[:end]
}

func TestDG4EnvManagerModuleEmbeddedAndCSPCompliant(t *testing.T) {
	src := dg4ReadEmbedded(t, "env-manager.js")

	if !reDG4ExportSymbol.MatchString(src) {
		t.Errorf("web/dist/env-manager.js must export at least one function or constant")
	}
	if m := reDG4UnsafeDOMOrScript.FindString(src); m != "" {
		t.Errorf("web/dist/env-manager.js violates strict CSP or DOM safety: found %q", m)
	}
	if m := reJSInlineStyle.FindString(src); m != "" {
		t.Errorf("web/dist/env-manager.js must not use inline styles: found %q", m)
	}
	if m := reNullInReplaceChildren.FindString(src); m != "" {
		t.Errorf("web/dist/env-manager.js must not pass nullable ternary directly to replaceChildren: %s", m)
	}
}

func TestDG4EnvManagerSecretMaskingActionsAndAttribution(t *testing.T) {
	src := dg4ReadEmbedded(t, "env-manager.js")
	appJS := readDistFile(t, "app.js")

	// Verify app.js attaches X-DG-Token on non-GET ctx.api requests.
	if !strings.Contains(appJS, `"X-DG-Token"`) && !strings.Contains(appJS, `'X-DG-Token'`) {
		t.Errorf("web/dist/app.js must attach X-DG-Token header on mutating API calls")
	}

	if !reDG4PasswordInput.MatchString(src) {
		t.Errorf(`web/dist/env-manager.js must render password-masked inputs (type: "password")`)
	}
	if !reDG4ClearInputValue.MatchString(src) {
		t.Errorf(`web/dist/env-manager.js must clear secret input values after submit (.value = "")`)
	}
	if !reDG4APICall.MatchString(src) || !reDG4HTTPPut.MatchString(src) {
		t.Errorf(`web/dist/env-manager.js must call ctx.api(..., { method: "PUT", ... })`)
	}
	if !reDG4SetPayload.MatchString(src) {
		t.Errorf("web/dist/env-manager.js must send set payload for set/replace/add actions")
	}
	if !reDG4UnsetPayload.MatchString(src) {
		t.Errorf("web/dist/env-manager.js must send unset payload for remove/unset actions")
	}
	if !reDG4ConfirmOwnerTrue.MatchString(src) {
		t.Errorf("web/dist/env-manager.js must include confirm_owner: true on .env writes")
	}
	if !reDG4ConfirmOwnerGuard.MatchString(src) {
		t.Errorf("web/dist/env-manager.js must guard destructive unset actions with ctx.confirmOwner(...)")
	}
	if !strings.Contains(src, "onSaved") {
		t.Errorf("web/dist/env-manager.js must invoke onSaved callback after successful mutations")
	}

	// Per-key set/missing and source badges.
	if !reDG4SetBadge.MatchString(src) || !reDG4MissingBadge.MatchString(src) {
		t.Errorf(`web/dist/env-manager.js must render "Set" and "Missing" status badges`)
	}
	if !reDG4SourceField.MatchString(src) {
		t.Errorf("web/dist/env-manager.js must render per-key source badges from item.source (global/project/os/missing)")
	}
	for _, srcKind := range []string{"global", "project", "os"} {
		if !strings.Contains(src, srcKind) {
			t.Errorf("web/dist/env-manager.js must handle source badge kind %q", srcKind)
		}
	}

	// App attribution and prefill support for Configure .env flow.
	if !reDG4AppAttribution.MatchString(src) {
		t.Errorf("web/dist/env-manager.js must render app attribution (.app / .apps) for each key")
	}
	if !reDG4PrefillKeys.MatchString(src) {
		t.Errorf("web/dist/env-manager.js must support pre-populating missing keys for the Configure .env flow")
	}
}

func TestDG4GlobalScreenWiresEnvManagerInConfigView(t *testing.T) {
	src := readDistFile(t, "screens/global.js")

	if !reDG4EnvManagerImport.MatchString(src) {
		t.Errorf(`web/dist/screens/global.js must import shared .env manager from "../env-manager.js"`)
	}

	cfgIdx := strings.Index(src, `if (key === "__config__")`)
	if cfgIdx < 0 {
		t.Fatalf(`web/dist/screens/global.js missing if (key === "__config__") branch`)
	}
	cfgEnd := strings.Index(src[cfgIdx:], "const item = resolveGlobalItem(")
	if cfgEnd < 0 {
		t.Fatalf("web/dist/screens/global.js missing resolveGlobalItem after __config__ branch")
	}
	cfgBlock := src[cfgIdx : cfgIdx+cfgEnd]

	if !reDG4GlobalEnvURL.MatchString(src) {
		t.Errorf("web/dist/screens/global.js must wire PUT /api/v1/global/env for global .env management")
	}
	if !strings.Contains(cfgBlock, "env_status") && !strings.Contains(src, "env_status") {
		t.Errorf("web/dist/screens/global.js __config__ view must pass data.env_status into the .env manager")
	}
	if !strings.Contains(cfgBlock, "glCache = null") || !strings.Contains(cfgBlock, "load()") {
		t.Errorf("web/dist/screens/global.js __config__ view must refresh global state on .env save")
	}
	if m := reDG4UnsafeDOMOrScript.FindString(src); m != "" {
		t.Errorf("web/dist/screens/global.js violates strict CSP or DOM safety: found %q", m)
	}
	if m := reJSInlineStyle.FindString(src); m != "" {
		t.Errorf("web/dist/screens/global.js must not use inline styles: found %q", m)
	}
	if primCount := len(rePrimaryCTA.FindAllString(src, -1)); primCount > 1 {
		t.Errorf("web/dist/screens/global.js defines %d primary CTAs, want <= 1", primCount)
	}
}

func TestDG4ProjectsScreenWiresEnvManagerInConfigView(t *testing.T) {
	src := readDistFile(t, "screens/projects.js")

	if !reDG4EnvManagerImport.MatchString(src) {
		t.Errorf(`web/dist/screens/projects.js must import shared .env manager from "../env-manager.js"`)
	}
	if !reDG4ProjectEnvURL.MatchString(src) {
		t.Errorf("web/dist/screens/projects.js must wire PUT /api/v1/projects/{slug}/env for project .env management")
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

	if !strings.Contains(cfgBlock, "env_status") {
		t.Errorf("web/dist/screens/projects.js __config__ view must pass ins.env_status into the .env manager")
	}
	if !strings.Contains(cfgBlock, "cache.ins.delete(slug)") || !strings.Contains(cfgBlock, "reload()") {
		t.Errorf("web/dist/screens/projects.js __config__ view must refresh project state on .env save")
	}
	if m := reDG4UnsafeDOMOrScript.FindString(src); m != "" {
		t.Errorf("web/dist/screens/projects.js violates strict CSP or DOM safety: found %q", m)
	}
	if m := reJSInlineStyle.FindString(src); m != "" {
		t.Errorf("web/dist/screens/projects.js must not use inline styles: found %q", m)
	}
	if primCount := len(rePrimaryCTA.FindAllString(src, -1)); primCount > 3 {
		t.Errorf("web/dist/screens/projects.js defines %d primary CTAs, want <= 3", primCount)
	}
}

func TestDG4MissingEnvBadgesOnGlobalAndProjectRows(t *testing.T) {
	globalJS := readDistFile(t, "screens/global.js")
	globalGroups := dg4ExtractFunction(t, globalJS, "function collectGlobalGroups(")
	if !reDG4MissingEnvKeysCheck.MatchString(globalGroups) {
		t.Errorf("web/dist/screens/global.js collectGlobalGroups must render a missing-env badge when missing_env_keys.length > 0")
	}

	projectsJS := readDistFile(t, "screens/projects.js")
	appBadgesFn := dg4ExtractFunction(t, projectsJS, "function appBadges(")
	projectGroups := dg4ExtractFunction(t, projectsJS, "function groupProjectItems(")
	if !reDG4MissingEnvKeysCheck.MatchString(appBadgesFn) && !reDG4MissingEnvKeysCheck.MatchString(projectGroups) {
		t.Errorf("web/dist/screens/projects.js appBadges/groupProjectItems must render a missing-env badge when missing_env_keys.length > 0")
	}
}

func TestDG4ToggleOnMissingEnvWarningModal(t *testing.T) {
	envMgrJS := dg4ReadEmbedded(t, "env-manager.js")
	globalJS := readDistFile(t, "screens/global.js")
	projectsJS := readDistFile(t, "screens/projects.js")

	// Global toggle must inspect toggle response for missing_env_keys when enabling.
	toggleGlobal := dg4ExtractFunction(t, globalJS, "async function toggleGlobalApp(")
	if !reDG4ToggleRespCapture.MatchString(toggleGlobal) {
		t.Errorf("web/dist/screens/global.js toggleGlobalApp must capture the toggle API response")
	}
	if !reDG4MissingEnvKeysCheck.MatchString(toggleGlobal) {
		t.Errorf("web/dist/screens/global.js toggleGlobalApp must check missing_env_keys when enabling an app or guard")
	}

	// Project toggle must inspect toggle response for missing_env_keys when enabling.
	projToggleIdx := strings.Index(projectsJS, "const toggleProjectApp = async (")
	if projToggleIdx < 0 {
		t.Fatalf("web/dist/screens/projects.js missing const toggleProjectApp = async (")
	}
	projToggleEnd := strings.Index(projectsJS[projToggleIdx:], "const mountSplit = () =>")
	if projToggleEnd < 0 {
		t.Fatalf("web/dist/screens/projects.js missing mountSplit after toggleProjectApp")
	}
	toggleProject := projectsJS[projToggleIdx : projToggleIdx+projToggleEnd]
	if !reDG4ToggleRespCapture.MatchString(toggleProject) {
		t.Errorf("web/dist/screens/projects.js toggleProjectApp must capture the toggle API response")
	}
	if !reDG4MissingEnvKeysCheck.MatchString(toggleProject) {
		t.Errorf("web/dist/screens/projects.js toggleProjectApp must check missing_env_keys when enabling an app")
	}

	// Warning modal contract: openModal + "Configure .env" action + missing keys list.
	combined := envMgrJS + "\n" + globalJS + "\n" + projectsJS
	if !reDG4ConfigureEnvCTA.MatchString(combined) {
		t.Errorf(`missing-env toggle warning modal must render a one-click "Configure .env" action`)
	}
	if !strings.Contains(envMgrJS, "openModal") && !strings.Contains(toggleGlobal, "openModal") {
		t.Errorf("missing-env toggle warning modal must open via ctx.openModal(...) in env-manager.js or screen toggle handlers")
	}
}
func dg4CSSRuleBody(css, selector string) (string, bool) {
	re := regexp.MustCompile(regexp.QuoteMeta(selector) + `\s*\{([^}]*)\}`)
	m := re.FindStringSubmatch(css)
	if len(m) < 2 {
		return "", false
	}
	return m[1], true
}

func TestDG4EnvManagerTonalLayoutAndNoVerticalGap(t *testing.T) {
	css := readDistFile(t, "app.css")

	for _, sel := range []string{".dg-env-row", ".dg-env-add"} {
		body, ok := dg4CSSRuleBody(css, sel)
		if !ok {
			t.Errorf("web/dist/app.css missing rule %s", sel)
			continue
		}
		if !strings.Contains(body, "var(--surface-container-lowest)") {
			t.Errorf("web/dist/app.css %s must use var(--surface-container-lowest), got %q", sel, body)
		}
	}

	envInputBody, ok := dg4CSSRuleBody(css, ".dg-env .dg-i")
	if !ok {
		t.Errorf("web/dist/app.css missing rule .dg-env .dg-i")
	} else if !strings.Contains(envInputBody, "var(--surface-container-low)") {
		t.Errorf("web/dist/app.css .dg-env .dg-i must use var(--surface-container-low), got %q", envInputBody)
	}

	hlInputBody, ok := dg4CSSRuleBody(css, ".dg-env-row--highlight .dg-i")
	if !ok {
		t.Errorf("web/dist/app.css missing rule .dg-env-row--highlight .dg-i")
	} else if !strings.Contains(hlInputBody, "var(--surface-container-lowest)") {
		t.Errorf("web/dist/app.css .dg-env-row--highlight .dg-i must use var(--surface-container-lowest), got %q", hlInputBody)
	}

	reEnvBorder := regexp.MustCompile(`\.dg-env[^{]*\{([^}]*)\}`)
	for _, m := range reEnvBorder.FindAllStringSubmatch(css, -1) {
		if strings.Contains(m[1], "1px solid") {
			t.Errorf("web/dist/app.css .dg-env* rule must not use 1px solid border: %q", m[0])
		}
	}

	addCtrlBody, ok := dg4CSSRuleBody(css, ".dg-env-add-controls")
	if !ok {
		t.Errorf("web/dist/app.css missing rule .dg-env-add-controls")
	} else {
		if strings.Contains(addCtrlBody, "260px") {
			t.Errorf("web/dist/app.css .dg-env-add-controls must not use 260px flex-basis, got %q", addCtrlBody)
		}
		reFlexNone := regexp.MustCompile(`flex\s*:\s*(?:none|0\s+0\s+auto)\b`)
		if !reFlexNone.MatchString(addCtrlBody) {
			t.Errorf("web/dist/app.css .dg-env-add-controls must use flex: none or flex: 0 0 auto, got %q", addCtrlBody)
		}
	}
}

func TestDG4EnvManagerCollapsiblePrefixPicker(t *testing.T) {
	src := dg4ReadEmbedded(t, "env-manager.js")

	if !strings.Contains(src, "envPrefixes") {
		t.Errorf("web/dist/env-manager.js EnvManager must accept envPrefixes option")
	}
	if !strings.Contains(src, "Add prefix key") {
		t.Errorf(`web/dist/env-manager.js must render toggle button labeled "Add prefix key"`)
	}
	if !strings.Contains(src, "aria-expanded") {
		t.Errorf(`web/dist/env-manager.js must track collapsible state with "aria-expanded"`)
	}
	if !regexp.MustCompile(`["']select["']`).MatchString(src) {
		t.Errorf("web/dist/env-manager.js must render a <select> of allowed prefixes")
	}
	if !strings.Contains(src, ".toUpperCase()") {
		t.Errorf("web/dist/env-manager.js must uppercase the suffix input via .toUpperCase()")
	}
	if !reDG4PasswordInput.MatchString(src) {
		t.Errorf(`web/dist/env-manager.js must render a password value <input>`)
	}
	if !regexp.MustCompile(`["']Add["']`).MatchString(src) {
		t.Errorf(`web/dist/env-manager.js must render an "Add" button in the prefix picker`)
	}
	if !regexp.MustCompile(`["']Cancel["']`).MatchString(src) {
		t.Errorf(`web/dist/env-manager.js must render a "Cancel" button in the prefix picker`)
	}
	rePrefixPut := regexp.MustCompile(`set\s*:\s*\{\s*\[\s*(?:fullKey|prefix\s*\+\s*suffix|key)\s*\]\s*:\s*val\s*\}\s*,\s*confirm_owner\s*:\s*true`)
	if !rePrefixPut.MatchString(src) {
		t.Errorf(`web/dist/env-manager.js must submit PUT body { set: { [fullKey]: val }, confirm_owner: true }`)
	}
	reEmptyGuard := regexp.MustCompile(`\.length\s*(?:>|\?|:)`)
	if !reEmptyGuard.MatchString(src) || !strings.Contains(src, "dg-env-add-controls") {
		t.Errorf("web/dist/env-manager.js must guard add-key UI on non-empty envPrefixes and use dg-env-add-controls")
	}
}

func TestDG4ProjectsScreenPassesActiveEnvPrefixes(t *testing.T) {
	src := readDistFile(t, "screens/projects.js")
	envStripFn := dg4ExtractFunction(t, src, "function envStrip(")

	if !strings.Contains(envStripFn, "envPrefixes") {
		t.Errorf("web/dist/screens/projects.js envStrip must pass envPrefixes into EnvManager")
	}
	if !strings.Contains(src, "env_prefixes") {
		t.Errorf("web/dist/screens/projects.js must collect active env_prefixes from enabled ins?.apps")
	}
	if !strings.Contains(src, "ins?.apps") {
		t.Errorf("web/dist/screens/projects.js must inspect ins?.apps when collecting envPrefixes")
	}
}

func TestDG4GlobalScreenPassesActiveEnvPrefixes(t *testing.T) {
	src := readDistFile(t, "screens/global.js")

	if !strings.Contains(src, "envPrefixes") {
		t.Errorf("web/dist/screens/global.js must pass envPrefixes into EnvManager")
	}
	if !strings.Contains(src, "env_prefixes") {
		t.Errorf("web/dist/screens/global.js must collect active env_prefixes")
	}
	if !strings.Contains(src, "data?.guards") {
		t.Errorf("web/dist/screens/global.js must inspect enabled data?.guards for env_prefixes")
	}
	if !strings.Contains(src, "data?.config?.apps") {
		t.Errorf("web/dist/screens/global.js must inspect enabled data?.config?.apps for env_prefixes")
	}
	if !strings.Contains(src, "data?.installed_apps") {
		t.Errorf("web/dist/screens/global.js must match enabled data?.config?.apps against data?.installed_apps")
	}
}
