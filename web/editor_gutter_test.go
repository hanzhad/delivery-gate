package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var (
	reEditableDefaultFalse = regexp.MustCompile(`editable\s*=\s*false`)
	reEditableTrue         = regexp.MustCompile(`editable\s*:\s*true`)
	reRevertGhostBtn       = regexp.MustCompile(`Button\(\{[^}]*label\s*:\s*["']Revert["'][^}]*variant\s*:\s*["']ghost["']|Button\(\{[^}]*variant\s*:\s*["']ghost["'][^}]*label\s*:\s*["']Revert["']`)
	reCloseGhostBtn        = regexp.MustCompile(`Button\(\{[^}]*label\s*:\s*["']Close["'][^}]*variant\s*:\s*["']ghost["']|Button\(\{[^}]*variant\s*:\s*["']ghost["'][^}]*label\s*:\s*["']Close["']`)
	reJSInlineStyle        = regexp.MustCompile(`(?i)(<style\b|\bstyle\s*=|\.style\.[a-zA-Z]|setAttribute\(\s*["']style["']|\bstyle\s*:\s*["'\x60])`)
	reCSSBlock             = regexp.MustCompile(`([^{}]+)\{([^{}]*)\}`)
)

func cssDeclsForSelector(css, target string) (string, bool) {
	var parts []string
	for _, m := range reCSSBlock.FindAllStringSubmatch(css, -1) {
		for _, sel := range strings.Split(m[1], ",") {
			if strings.TrimSpace(sel) == target {
				parts = append(parts, m[2])
			}
		}
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, ";"), true
}

func extractFunctionBlock(t *testing.T, src, startMarker, endMarker string) string {
	t.Helper()
	idx := strings.Index(src, startMarker)
	if idx < 0 {
		t.Fatalf("missing %q", startMarker)
	}
	block := src[idx:]
	if endMarker != "" {
		if end := strings.Index(block, endMarker); end > 0 {
			block = block[:end]
		}
	}
	return block
}

func TestEditableFileViewerContract(t *testing.T) {
	kitJS := readDistFile(t, "kit.js")
	fvBlock := extractFunctionBlock(t, kitJS, "export function FileViewer(", "\nexport function AppShell(")

	for _, param := range []string{"editable", "initialContent", "onChange"} {
		if !strings.Contains(fvBlock, param) {
			t.Errorf("web/dist/kit.js FileViewer missing parameter %q", param)
		}
	}

	for _, want := range []string{
		"dg-ed-wrap",
		"dg-ed-gut",
		"dg-ed-stage",
		"dg-ed-hl",
		"dg-ed-ta",
		"highlightCode(",
		"dg-gut-add",
		"dg-gut-mod",
		"dg-gut-del",
		"dg-gut-pop",
		`"Revert"`,
		`"Close"`,
	} {
		if !strings.Contains(kitJS, want) {
			t.Errorf("web/dist/kit.js missing editable FileViewer token %q", want)
		}
	}

	if !reRevertGhostBtn.MatchString(kitJS) {
		t.Errorf(`web/dist/kit.js editable FileViewer must render "Revert" as a ghost Button`)
	}
	if !reCloseGhostBtn.MatchString(kitJS) {
		t.Errorf(`web/dist/kit.js editable FileViewer must render "Close" as a ghost Button`)
	}
}

func TestEditableFileViewerCSSAndNoInlineStyle(t *testing.T) {
	kitCSS := readDistFile(t, "kit.css")
	appCSS := readDistFile(t, "app.css")
	combinedDesktop := desktopCSS(kitCSS) + "\n" + desktopCSS(appCSS)

	for _, sel := range []string{
		".dg-ed-wrap",
		".dg-ed-gut",
		".dg-ed-stage",
		".dg-ed-hl",
		".dg-ed-ta",
		".dg-gut-add",
		".dg-gut-mod",
		".dg-gut-del",
		".dg-gut-pop",
	} {
		if _, ok := cssDeclsForSelector(combinedDesktop, sel); !ok {
			t.Errorf("web/dist/kit.css or app.css missing desktop %s rule", sel)
		}
	}

	if decls, ok := cssDeclsForSelector(combinedDesktop, ".dg-ed-wrap"); ok {
		norm := compactCSS(decls)
		for _, want := range []string{"flex:1", "min-height:0"} {
			if !strings.Contains(norm, want) {
				t.Errorf(".dg-ed-wrap must set %q for full-height layout, got %q", want, decls)
			}
		}
	}

	if decls, ok := cssDeclsForSelector(combinedDesktop, ".dg-ed-stage"); ok {
		norm := compactCSS(decls)
		if !strings.Contains(norm, "flex:1") {
			t.Errorf(".dg-ed-stage must set flex:1, got %q", decls)
		}
	}

	for _, sel := range []string{".dg-ed-hl", ".dg-ed-ta"} {
		if decls, ok := cssDeclsForSelector(combinedDesktop, sel); ok {
			norm := compactCSS(decls)
			if !strings.Contains(norm, "white-space:pre") {
				t.Errorf("%s must set white-space:pre to prevent soft-wrap drift, got %q", sel, decls)
			}
		}
	}

	for name, css := range map[string]string{"kit.css": kitCSS, "app.css": appCSS} {
		if m := reHexColor.FindString(css); m != "" {
			t.Errorf("web/dist/%s contains forbidden raw hex color %q", name, m)
		}
		if reOnePxSolid.MatchString(css) {
			t.Errorf("web/dist/%s contains forbidden 1px solid border", name)
		}
		if strings.Contains(css, "calc(100vh") {
			t.Errorf("web/dist/%s contains forbidden calc(100vh layout expression", name)
		}
	}

	for _, name := range []string{"kit.js", "app.js"} {
		src := readDistFile(t, name)
		if m := reJSInlineStyle.FindString(src); m != "" {
			t.Errorf("web/dist/%s contains forbidden inline style %q", name, m)
		}
	}
}

func TestConfigEditorUsesEditableFileViewerWithoutDiffCard(t *testing.T) {
	appJS := readDistFile(t, "app.js")
	cfgBlock := extractFunctionBlock(t, appJS, "function configEditor(", "\nfunction configPage(")

	if !reEditableTrue.MatchString(cfgBlock) {
		t.Errorf("web/dist/app.js configEditor must pass editable: true to FileViewer for Raw JSON")
	}
	for _, want := range []string{"FileViewer(", "initialContent", "onChange"} {
		if !strings.Contains(cfgBlock, want) {
			t.Errorf("web/dist/app.js configEditor missing %q", want)
		}
	}
	for _, forbidden := range []string{`crd("Diff"`, `"No changes."`, `id:"dg-cr"`} {
		if strings.Contains(cfgBlock, forbidden) {
			t.Errorf("web/dist/app.js configEditor must remove %q", forbidden)
		}
	}
}

func TestReadOnlyFileViewerDefaultsAndCallSites(t *testing.T) {
	kitJS := readDistFile(t, "kit.js")
	fvBlock := extractFunctionBlock(t, kitJS, "export function FileViewer(", "\nexport function AppShell(")
	if !reEditableDefaultFalse.MatchString(fvBlock) {
		t.Errorf("web/dist/kit.js FileViewer must default editable to false")
	}

	inspectorJS := readDistFile(t, "entity-inspector.js")
	if reEditableTrue.MatchString(inspectorJS) {
		t.Errorf("web/dist/entity-inspector.js must keep app and preset docs read-only")
	}

	appJS := readDistFile(t, "app.js")
	filesBlock := extractFunctionBlock(t, appJS, "function appFilesView(", "\nfunction addToProjectModal(")
	if reEditableTrue.MatchString(filesBlock) {
		t.Errorf("web/dist/app.js appFilesView must keep file previews read-only")
	}

	cfgBlock := extractFunctionBlock(t, appJS, "function configEditor(", "\nfunction configPage(")
	if idx := strings.Index(cfgBlock, `filename:"resolved.json"`); idx >= 0 {
		lineEnd := strings.IndexByte(cfgBlock[idx:], '\n')
		resolvedLine := cfgBlock[idx:]
		if lineEnd > 0 {
			resolvedLine = resolvedLine[:lineEnd]
		}
		if reEditableTrue.MatchString(resolvedLine) {
			t.Errorf("web/dist/app.js configEditor resolved.json FileViewer must remain read-only")
		}
	}
}

var (
	reConfigModeJSON    = regexp.MustCompile(`\bmode\s*=\s*["']json["']`)
	reConfigModeForm    = regexp.MustCompile(`\bmode\s*=\s*["']form["']`)
	reConfigFormTab     = regexp.MustCompile(`\[\s*["']form["']\s*,\s*["']Form["']\s*\]`)
	reConfigJSONTab     = regexp.MustCompile(`\[\s*["']json["']\s*,\s*["'][^"']+["']\s*\]`)
	reConfigResolvedTab = regexp.MustCompile(`\[\s*["']resolved["']\s*,\s*["']Resolved["']\s*\]`)
)

func TestConfigEditorDefaultsToRawJSONWithoutFormStub(t *testing.T) {
	appJS := readDistFile(t, "app.js")
	cfgBlock := extractFunctionBlock(t, appJS, "function configEditor(", "\nfunction configPage(")

	if !reConfigModeJSON.MatchString(cfgBlock) {
		t.Errorf(`web/dist/app.js configEditor must default mode to "json"`)
	}
	if reConfigModeForm.MatchString(cfgBlock) {
		t.Errorf(`web/dist/app.js configEditor must not default mode to "form"`)
	}
	if reConfigFormTab.MatchString(cfgBlock) {
		t.Errorf(`web/dist/app.js configEditor must not render a ["form","Form"] tab`)
	}
	if !reConfigJSONTab.MatchString(cfgBlock) {
		t.Errorf(`web/dist/app.js configEditor must render a ["json", ...] tab`)
	}
	if !reConfigResolvedTab.MatchString(cfgBlock) {
		t.Errorf(`web/dist/app.js configEditor must render a ["resolved","Resolved"] tab`)
	}

	for _, rel := range []string{"screens/projects.js", "screens/global.js"} {
		src := readDistFile(t, rel)
		if strings.Contains(src, "Form, Raw JSON, Resolved") {
			t.Errorf(`web/dist/%s must not display "Form, Raw JSON, Resolved"`, rel)
		}
		if !strings.Contains(src, "Raw JSON, Resolved") {
			t.Errorf(`web/dist/%s must display "Raw JSON, Resolved"`, rel)
		}
	}
}
