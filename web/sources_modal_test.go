package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var (
	reSourcesTonalBtn      = regexp.MustCompile(`(?:Button\s*\(\s*\{[^}]*label\s*:\s*["']Sources["'][^}]*variant\s*:\s*["']tonal["']|Button\s*\(\s*\{[^}]*variant\s*:\s*["']tonal["'][^}]*label\s*:\s*["']Sources["']|U\.btn\s*\(\s*["']Sources["'][^)]*["']tonal["']\s*\))`)
	reSourcesConfirmOwner  = regexp.MustCompile(`confirm_owner\s*:\s*true`)
	reSourcesHTTPPost      = regexp.MustCompile(`method\s*:\s*["']POST["']`)
	reSourcesCatCacheReset = regexp.MustCompile(`catCache\s*=\s*null`)
	reSourcesDoneCall      = regexp.MustCompile(`\bdone\s*\(\s*\)`)
	reSourcesInlineStyle   = regexp.MustCompile(`\bstyle\s*:|\.style\b`)
	reSourcesOfficial      = regexp.MustCompile(`["']official["']`)
	reSourcesAddLabel      = regexp.MustCompile(`["']Add source["']`)
	reSourcesRemoveLabel   = regexp.MustCompile(`["']Remove["']`)
	reSourcesInputEl       = regexp.MustCompile(`U\.el\s*\(\s*["']input["']`)
	reSourcesFieldURL      = regexp.MustCompile(`\burl\b`)
	reSourcesFieldName     = regexp.MustCompile(`\bname\b`)
	reSourcesFieldRef      = regexp.MustCompile(`\bref\b`)
)

func extractStoreFunctionBlock(t *testing.T, storeJS, funcPrefix string) string {
	t.Helper()
	start := strings.Index(storeJS, funcPrefix)
	if start < 0 {
		t.Fatalf("web/dist/screens/store.js missing %s", funcPrefix)
	}
	block := storeJS[start:]
	if end := strings.Index(block[1:], "\nfunction "); end > 0 {
		block = block[:end+1]
	}
	return block
}

func TestStoreCatalogHeaderHasTonalSourcesButton(t *testing.T) {
	storeJS := readDistFile(t, "screens/store.js")
	catBlock := extractStoreFunctionBlock(t, storeJS, "function catalog(")

	if !reSourcesTonalBtn.MatchString(catBlock) {
		t.Errorf("web/dist/screens/store.js catalog() must render a tonal \"Sources\" button in the header")
	}
	if !strings.Contains(catBlock, `"sliders"`) && !strings.Contains(catBlock, `'sliders'`) {
		t.Errorf("web/dist/screens/store.js catalog() Sources button must use the \"sliders\" icon")
	}
	if !strings.Contains(catBlock, "openSources(") {
		t.Errorf("web/dist/screens/store.js catalog() Sources button must invoke openSources(")
	}
	if !strings.Contains(catBlock, `"Register local"`) && !strings.Contains(catBlock, `'Register local'`) {
		t.Errorf("web/dist/screens/store.js catalog() must preserve the \"Register local\" header button")
	}
	if primCount := len(rePrimaryCTA.FindAllString(storeJS, -1)); primCount > 3 {
		t.Errorf("web/dist/screens/store.js defines %d primary CTAs, want <= 3", primCount)
	}
}

func TestStoreSourcesModalLoadsAndListsRegistries(t *testing.T) {
	storeJS := readDistFile(t, "screens/store.js")
	modal := extractStoreFunctionBlock(t, storeJS, "function openSources(")

	if !strings.Contains(modal, "ctx.openModal(") {
		t.Errorf("openSources must open a modal via ctx.openModal(")
	}
	if !strings.Contains(modal, "/api/v1/store/sources") {
		t.Errorf("openSources must fetch connected registries from GET /api/v1/store/sources")
	}
	if !strings.Contains(modal, "isConnected") {
		t.Errorf("openSources must guard async DOM updates with an isConnected check")
	}
	if !reSourcesOfficial.MatchString(modal) {
		t.Errorf("openSources must render the built-in \"official\" registry entry")
	}
	if !strings.Contains(modal, ".sources") {
		t.Errorf("openSources must read the configured registries list from response.sources")
	}
	if !strings.Contains(modal, ".url") || !strings.Contains(modal, ".ref") {
		t.Errorf("openSources must display each custom source's url and ref fields")
	}
}

func TestStoreSourcesModalRemoveActionRequiresConfirmOwner(t *testing.T) {
	storeJS := readDistFile(t, "screens/store.js")
	modal := extractStoreFunctionBlock(t, storeJS, "function openSources(")

	if !reSourcesRemoveLabel.MatchString(modal) {
		t.Errorf("openSources must render a \"Remove\" action for custom sources")
	}
	if !strings.Contains(modal, "ctx.confirmOwner(") {
		t.Errorf("openSources must guard source removal with ctx.confirmOwner(")
	}
	if !strings.Contains(modal, "/api/v1/store/sources/remove") {
		t.Errorf("openSources must call POST /api/v1/store/sources/remove on confirmed removal")
	}
	if !reSourcesHTTPPost.MatchString(modal) {
		t.Errorf("openSources must use HTTP POST for source mutations")
	}
	if !reSourcesConfirmOwner.MatchString(modal) {
		t.Errorf("openSources must include confirm_owner: true in source mutation payloads")
	}
	if !reSourcesCatCacheReset.MatchString(modal) {
		t.Errorf("openSources must invalidate catCache = null after removing a source")
	}
	if !reSourcesDoneCall.MatchString(modal) {
		t.Errorf("openSources must invoke done() to refresh the Store catalog after removing a source")
	}
}

func TestStoreSourcesModalAddSourceFormAndRefresh(t *testing.T) {
	storeJS := readDistFile(t, "screens/store.js")
	modal := extractStoreFunctionBlock(t, storeJS, "function openSources(")

	if !reSourcesAddLabel.MatchString(modal) {
		t.Errorf("openSources must render an \"Add source\" action")
	}
	if inputs := len(reSourcesInputEl.FindAllString(modal, -1)); inputs < 3 {
		t.Errorf("openSources must render at least 3 input fields (url, name, ref), got %d", inputs)
	}
	if !reSourcesFieldURL.MatchString(modal) || !reSourcesFieldName.MatchString(modal) || !reSourcesFieldRef.MatchString(modal) {
		t.Errorf("openSources Add source form must bind url, name, and ref fields")
	}
	if !strings.Contains(modal, "/api/v1/store/sources/add") {
		t.Errorf("openSources must call POST /api/v1/store/sources/add when adding a source")
	}
	if !reSourcesHTTPPost.MatchString(modal) {
		t.Errorf("openSources must use HTTP POST for /api/v1/store/sources/add")
	}
	if !reSourcesConfirmOwner.MatchString(modal) {
		t.Errorf("openSources must send confirm_owner: true when adding a source")
	}
	if !reSourcesCatCacheReset.MatchString(modal) {
		t.Errorf("openSources must clear catCache = null after adding a source")
	}
	if !reSourcesDoneCall.MatchString(modal) {
		t.Errorf("openSources must invoke done() to refresh the Store catalog after adding a source")
	}
	if reSourcesInlineStyle.MatchString(modal) {
		t.Errorf("openSources must not use inline style properties")
	}
	if strings.Contains(modal, "innerHTML") {
		t.Errorf("openSources must not use innerHTML")
	}
}
