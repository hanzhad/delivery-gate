package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var (
	reOverflowImportEI    = regexp.MustCompile(`import\s*\{[^}]*\bOverflowMenu\b[^}]*\}\s*from\s*["']\./kit\.js["']`)
	reMenuActionsParam    = regexp.MustCompile(`export\s+function\s+EntityInspector\s*\(\s*\{[^}]*\bmenuActions\b`)
	reOverflowRoleMenu    = regexp.MustCompile(`(?:role\s*[:=]\s*["']menu["']|setAttribute\(\s*["']role["']\s*,\s*["']menu["']\s*\))`)
	reAriaHasPopupMenu    = regexp.MustCompile(`(?:["']aria-haspopup["']\s*:\s*["']menu["']|ariaHasPopup\s*=\s*["']menu["']|setAttribute\(\s*["']aria-haspopup["']\s*,\s*["']menu["']\s*\))`)
	reDocAddListener      = regexp.MustCompile(`document\.addEventListener\(\s*["']([a-z]+)["']\s*,\s*([A-Za-z0-9_$]+)`)
	reDocRemoveListener   = regexp.MustCompile(`document\.removeEventListener\(\s*["']([a-z]+)["']\s*,\s*([A-Za-z0-9_$]+)`)
	reEscapeKeyCheck      = regexp.MustCompile(`\.key\s*===\s*["']Escape["']`)
	reTopLevelMainSet     = regexp.MustCompile(`U\.set\(\s*main\s*,[^;]*wb\.root\s*\)`)
	reConfigBranchStart   = regexp.MustCompile(`if\s*\(\s*key\s*===\s*["']__config__["']\s*\)\s*\{`)
	reGlobalConfigBtn     = regexp.MustCompile(`["']Global config["']`)
	reUninstallDangerItem = regexp.MustCompile(`(?s)["']Uninstall["'][^}]*tone\s*:\s*["']danger["']|tone\s*:\s*["']danger["'][^}]*["']Uninstall["']`)
	reActionsArrayBlock   = regexp.MustCompile(`(?s)const\s+actions\s*=\s*\[(.*?)\];`)
	reMenuActionsBlock    = regexp.MustCompile(`(?s)const\s+menuActions\s*=\s*\[(.*?)\];`)
	reMenuCSSBlock        = regexp.MustCompile(`(?s)([^{}]+)\{([^{}]*)\}`)
)

func extractBracedBlock(src string, openIdx int) (string, bool) {
	if openIdx < 0 || openIdx >= len(src) || src[openIdx] != '{' {
		return "", false
	}
	depth := 0
	var quote byte
	escaped := false
	for i := openIdx; i < len(src); i++ {
		c := src[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			quote = c
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return src[openIdx+1 : i], true
			}
		}
	}
	return "", false
}

func TestOverflowMenuIconsKitAndCSS(t *testing.T) {
	t.Run("more-vertical icon", func(t *testing.T) {
		iconsSrc := readDistFile(t, "icons.js")
		iconSet := map[string]bool{}
		for _, m := range reIconKey.FindAllStringSubmatch(iconsSrc, -1) {
			iconSet[m[1]] = true
		}
		if !iconSet["more-vertical"] {
			t.Errorf(`web/dist/icons.js missing required vector icon "more-vertical"`)
		}
	})

	t.Run("OverflowMenu primitive and listener cleanup", func(t *testing.T) {
		kitSrc := readDistFile(t, "kit.js")
		declIdx := strings.Index(kitSrc, "export function OverflowMenu(")
		if declIdx < 0 {
			t.Fatalf("web/dist/kit.js must export function OverflowMenu")
		}
		bodyStart := strings.Index(kitSrc[declIdx:], ") {")
		if bodyStart < 0 {
			bodyStart = strings.Index(kitSrc[declIdx:], "){")
		}
		if bodyStart < 0 {
			t.Fatalf("web/dist/kit.js OverflowMenu missing parameter close before body")
		}
		braceIdx := declIdx + bodyStart + strings.Index(kitSrc[declIdx+bodyStart:], "{")
		body, ok := extractBracedBlock(kitSrc, braceIdx)
		if !ok {
			t.Fatalf("web/dist/kit.js OverflowMenu has unterminated function body")
		}

		if !reOverflowRoleMenu.MatchString(body) {
			t.Errorf(`OverflowMenu must render menu container with role="menu"`)
		}
		if !reAriaHasPopupMenu.MatchString(body) {
			t.Errorf(`OverflowMenu trigger must set aria-haspopup="menu"`)
		}
		if !reEscapeKeyCheck.MatchString(body) {
			t.Errorf("OverflowMenu must handle Escape key to close the menu")
		}

		added := reDocAddListener.FindAllStringSubmatch(body, -1)
		if len(added) == 0 {
			t.Fatalf("OverflowMenu must attach document listener(s) for outside-click/Escape dismissal")
		}
		removed := map[string]bool{}
		for _, m := range reDocRemoveListener.FindAllStringSubmatch(body, -1) {
			removed[m[1]+":"+m[2]] = true
		}
		for _, m := range added {
			key := m[1] + ":" + m[2]
			if !removed[key] {
				t.Errorf("OverflowMenu registers document listener (%s, %s) without matching document.removeEventListener cleanup", m[1], m[2])
			}
		}

		closeIdx := strings.Index(body, "const close = () => {")
		if closeIdx < 0 {
			closeIdx = strings.Index(body, "function close(")
		}
		if closeIdx < 0 {
			t.Errorf("OverflowMenu must define a close() function that removes document listeners on every close path")
		} else {
			bracePos := closeIdx + strings.Index(body[closeIdx:], "{")
			closeBody, ok := extractBracedBlock(body, bracePos)
			if !ok {
				t.Fatalf("OverflowMenu close() has unterminated body")
			}
			for _, m := range added {
				if !strings.Contains(closeBody, "document.removeEventListener") || !strings.Contains(closeBody, m[1]) || !strings.Contains(closeBody, m[2]) {
					t.Errorf("OverflowMenu close() must call document.removeEventListener(%q, %s)", m[1], m[2])
				}
			}
		}
	})

	t.Run("kit.css menu styles use tokens only", func(t *testing.T) {
		css := readDistFile(t, "kit.css")
		requiredSelectors := []string{
			".dg-menu-wrap",
			".dg-menu",
			".dg-menu-item",
			".dg-menu-item--danger",
			".dg-menu-sep",
		}
		found := map[string]bool{}
		for _, m := range reMenuCSSBlock.FindAllStringSubmatch(css, -1) {
			sel := strings.TrimSpace(m[1])
			decls := m[2]
			if !strings.Contains(sel, ".dg-menu") {
				continue
			}
			for _, req := range requiredSelectors {
				if strings.Contains(sel, req) {
					found[req] = true
				}
			}
			if reOnePxSolid.MatchString(decls) {
				t.Errorf("web/dist/kit.css selector %q uses forbidden 1px solid border", sel)
			}
			if hex := reHexColor.FindString(decls); hex != "" {
				t.Errorf("web/dist/kit.css selector %q uses forbidden raw hex color %s", sel, hex)
			}
		}
		for _, req := range requiredSelectors {
			if !found[req] {
				t.Errorf("web/dist/kit.css missing required menu selector %q", req)
			}
		}
		if !strings.Contains(css, "var(--") {
			t.Errorf("web/dist/kit.css must style menu components using tokens.css variables")
		}
	})
}

func TestEntityInspectorOverflowMenu(t *testing.T) {
	src := readDistFile(t, "entity-inspector.js")

	if !reOverflowImportEI.MatchString(src) {
		t.Errorf("web/dist/entity-inspector.js must import OverflowMenu from ./kit.js")
	}
	if !reMenuActionsParam.MatchString(src) {
		t.Errorf("web/dist/entity-inspector.js EntityInspector must accept menuActions parameter")
	}
	if strings.Contains(src, "U.extLink(") {
		t.Errorf("web/dist/entity-inspector.js must not render inline U.extLink() in header; place Open on GitHub inside OverflowMenu")
	}
	if !strings.Contains(src, "OverflowMenu(") {
		t.Errorf("web/dist/entity-inspector.js must render OverflowMenu(...)")
	}
	if !strings.Contains(src, `"Open on GitHub"`) {
		t.Errorf(`web/dist/entity-inspector.js must keep "Open on GitHub" inside the overflow menu`)
	}
}

func TestGlobalToolbarAndBannerContract(t *testing.T) {
	src := readDistFile(t, "screens/global.js")

	t.Run("system protection banner placement", func(t *testing.T) {
		cfgLoc := reConfigBranchStart.FindStringIndex(src)
		if cfgLoc == nil {
			t.Fatalf(`web/dist/screens/global.js missing __config__ branch in renderRight`)
		}
		cfgBody, ok := extractBracedBlock(src, cfgLoc[1]-1)
		if !ok {
			t.Fatalf(`web/dist/screens/global.js has unterminated __config__ branch`)
		}
		if !strings.Contains(cfgBody, "systemProtectionBanner(") {
			t.Errorf(`web/dist/screens/global.js must render systemProtectionBanner(...) inside Global configuration (__config__)`)
		}

		mainSet := reTopLevelMainSet.FindString(src)
		if mainSet == "" {
			t.Fatalf("web/dist/screens/global.js missing top-level U.set(main, ..., wb.root)")
		}
		if strings.Contains(mainSet, "systemProtectionBanner(") {
			t.Errorf("web/dist/screens/global.js must not unconditionally call systemProtectionBanner() in top-level U.set(main, ...); show top-level banner only when protection is disabled")
		}
		if !strings.Contains(mainSet, "?") && !strings.Contains(mainSet, "Off") && !strings.Contains(mainSet, "Disabled") && !strings.Contains(mainSet, "disabled") {
			t.Errorf("web/dist/screens/global.js top-level U.set(main, ..., wb.root) must only include the banner when system protection is disabled, got: %s", mainSet)
		}
		if !strings.Contains(src, "isSystemProtectionOff") && !strings.Contains(src, "enabled === false") && !strings.Contains(src, "!on") {
			t.Errorf("web/dist/screens/global.js must explicitly check when system protection is disabled")
		}
	})

	t.Run("item toolbar actions and overflow menu", func(t *testing.T) {
		if strings.Contains(src, `"Add / Remove"`) {
			t.Errorf(`web/dist/screens/global.js must rename "Add / Remove" to "Projects & Global"`)
		}
		if !strings.Contains(src, `"Projects & Global"`) {
			t.Errorf(`web/dist/screens/global.js must use label "Projects & Global"`)
		}

		buildEntityBody := extractJSFuncBody(t, src, "buildEntity")
		if !strings.Contains(buildEntityBody, "settingsActions") || !reGlobalConfigBtn.MatchString(buildEntityBody) {
			t.Errorf(`web/dist/screens/global.js buildEntity() must keep "Global config" in settingsActions`)
		}

		actionMatches := reActionsArrayBlock.FindAllStringSubmatch(src, -1)
		if len(actionMatches) == 0 {
			t.Fatalf("web/dist/screens/global.js missing item header actions array")
		}
		for _, m := range actionMatches {
			if reGlobalConfigBtn.MatchString(m[1]) {
				t.Errorf(`web/dist/screens/global.js must remove "Global config" from item header actions array`)
			}
			if strings.Contains(m[1], `"Uninstall"`) {
				t.Errorf(`web/dist/screens/global.js must move "Uninstall" out of inline header actions into menuActions`)
			}
		}

		menuMatch := reMenuActionsBlock.FindStringSubmatch(src)
		if menuMatch == nil {
			t.Fatalf("web/dist/screens/global.js must define menuActions array for EntityInspector")
		}
		if !strings.Contains(menuMatch[1], `"Uninstall"`) {
			t.Errorf(`web/dist/screens/global.js menuActions must contain "Uninstall"`)
		}
		if !reUninstallDangerItem.MatchString(menuMatch[1]) {
			t.Errorf(`web/dist/screens/global.js menuActions "Uninstall" item must specify tone: "danger"`)
		}
		if !strings.Contains(src, "menuActions") {
			t.Errorf("web/dist/screens/global.js must pass menuActions to EntityInspector")
		}
	})
}
