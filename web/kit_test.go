package web_test

import (
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var (
	reHexColor    = regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b`)
	reOnePxSolid  = regexp.MustCompile(`(?i)\b1px\s+solid\b`)
	reInlineStyle = regexp.MustCompile(`(?i)(<style\b|\bstyle\s*=|<script\b[^>]*>[^<]+</script>|\bon[a-z]+\s*=)`)
	reUnsafeDOM   = regexp.MustCompile(`\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write|execCommand|eval)\b|new\s+Function\b`)
	reKillList    = regexp.MustCompile(`(\bDEMO\b|/tmp/[^\s"'` + "`" + `]*nonexistent|Encrypted on disk)`)
	reCSSVarHex   = regexp.MustCompile(`--([a-z0-9-]+)\s*:\s*(#[0-9a-fA-F]{6})\s*;`)
	reRailWidthPx = regexp.MustCompile(`--rail-width\s*:\s*(\d+)px\s*;`)
	reExportFunc  = regexp.MustCompile(`export\s+(?:function|const)\s+([A-Za-z0-9_]+)`)
	reIconKey     = regexp.MustCompile(`"([a-z0-9-]+)"\s*:\s*\[`)
)

func lintWebFile(relPath, src string) []string {
	var errs []string
	ext := strings.ToLower(filepath.Ext(relPath))
	base := filepath.Base(relPath)

	if base != "tokens.css" && (ext == ".css" || ext == ".js" || ext == ".html") {
		if m := reHexColor.FindString(src); m != "" {
			errs = append(errs, "raw hex color "+m+" outside tokens.css")
		}
	}
	if ext == ".css" && reOnePxSolid.MatchString(src) {
		errs = append(errs, "forbidden 1px solid wireframe border in "+relPath)
	}
	if ext == ".html" && reInlineStyle.MatchString(src) {
		errs = append(errs, "forbidden inline style/script/handler in "+relPath)
	}
	if ext == ".js" && reUnsafeDOM.MatchString(src) {
		errs = append(errs, "forbidden unsafe DOM/eval/execCommand API in "+relPath)
	}
	for _, r := range src {
		if r >= 0x2190 && r <= 0x2BFF {
			errs = append(errs, "forbidden Unicode dingbat U+"+strings.ToUpper(strconv.FormatInt(int64(r), 16))+" in "+relPath)
			break
		}
	}
	if m := reKillList.FindString(src); m != "" {
		errs = append(errs, "forbidden kill-list token "+m+" in "+relPath)
	}
	return errs
}

func parseThemeBlocks(css string) (light, dark map[string]string) {
	light = map[string]string{}
	dark = map[string]string{}
	darkIdx := strings.Index(css, `[data-theme="dark"]`)
	if darkIdx < 0 {
		return light, dark
	}
	lightPart := css[:darkIdx]
	darkPart := css[darkIdx:]
	if mediaIdx := strings.Index(darkPart, "@media"); mediaIdx > 0 {
		darkPart = darkPart[:mediaIdx]
	}
	for _, m := range reCSSVarHex.FindAllStringSubmatch(lightPart, -1) {
		light[m[1]] = strings.ToUpper(m[2])
	}
	for _, m := range reCSSVarHex.FindAllStringSubmatch(darkPart, -1) {
		dark[m[1]] = strings.ToUpper(m[2])
	}
	return light, dark
}

func hexToLuminance(hex string) float64 {
	h := strings.TrimPrefix(hex, "#")
	r, _ := strconv.ParseUint(h[0:2], 16, 8)
	g, _ := strconv.ParseUint(h[2:4], 16, 8)
	b, _ := strconv.ParseUint(h[4:6], 16, 8)
	lin := func(c uint64) float64 {
		v := float64(c) / 255.0
		if v <= 0.03928 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	return 0.2126*lin(r) + 0.7152*lin(g) + 0.0722*lin(b)
}

func contrastRatio(hexA, hexB string) float64 {
	l1 := hexToLuminance(hexA)
	l2 := hexToLuminance(hexB)
	if l1 < l2 {
		l1, l2 = l2, l1
	}
	return (l1 + 0.05) / (l2 + 0.05)
}

func TestZoneA0TokensLock(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("dist", "tokens.css"))
	if err != nil {
		t.Fatalf("read web/dist/tokens.css: %v", err)
	}
	css := string(raw)
	light, dark := parseThemeBlocks(css)

	wantLight := map[string]string{
		"primary":                   "#004C22",
		"on-primary":                "#FFFFFF",
		"primary-container":         "#166534",
		"on-primary-container":      "#93E0A2",
		"primary-tint":              "#EAF4E7",
		"on-primary-tint":           "#003918",
		"secondary":                 "#A53C19",
		"on-secondary":              "#FFFFFF",
		"secondary-container":       "#FFDBD1",
		"on-secondary-container":    "#5F1600",
		"tertiary":                  "#722736",
		"on-tertiary":               "#FFFFFF",
		"tertiary-container":        "#FFD9DD",
		"on-tertiary-container":     "#5C1626",
		"error":                     "#BA1A1A",
		"on-error":                  "#FFFFFF",
		"error-container":           "#FFDAD6",
		"on-error-container":        "#93000A",
		"background":                "#F8F9FB",
		"on-background":             "#191C1E",
		"surface":                   "#F8F9FB",
		"surface-dim":               "#D8DADC",
		"surface-bright":            "#FFFFFF",
		"surface-container-lowest":  "#FFFFFF",
		"surface-container-low":     "#F2F4F6",
		"surface-container":         "#ECEEF0",
		"surface-container-high":    "#E6E8EA",
		"surface-container-highest": "#E0E3E5",
		"on-surface":                "#191C1E",
		"surface-variant":           "#DBE5D9",
		"on-surface-variant":        "#404940",
		"outline":                   "#707A6F",
		"outline-variant":           "#C4C7C9",
		"inverse-surface":           "#2D3133",
		"inverse-on-surface":        "#EFF1F3",
		"inverse-primary":           "#8BD79B",
	}
	wantDark := map[string]string{
		"primary":                   "#8BD79B",
		"on-primary":                "#003918",
		"primary-container":         "#166534",
		"on-primary-container":      "#93E0A2",
		"primary-tint":              "#15281C",
		"on-primary-tint":           "#A6F4B5",
		"secondary":                 "#FFB59F",
		"on-secondary":              "#5F1600",
		"secondary-container":       "#5F1600",
		"on-secondary-container":    "#FFDBD1",
		"tertiary":                  "#FFB2BB",
		"on-tertiary":               "#5C1626",
		"tertiary-container":        "#5C1626",
		"on-tertiary-container":     "#FFD9DD",
		"error":                     "#FFB4AB",
		"on-error":                  "#690005",
		"error-container":           "#93000A",
		"on-error-container":        "#FFDAD6",
		"background":                "#101415",
		"on-background":             "#E0E3E5",
		"surface":                   "#101415",
		"surface-dim":               "#0B0F10",
		"surface-bright":            "#363A3B",
		"surface-container-lowest":  "#0B0F10",
		"surface-container-low":     "#191C1E",
		"surface-container":         "#1D2022",
		"surface-container-high":    "#272A2C",
		"surface-container-highest": "#323537",
		"on-surface":                "#E0E3E5",
		"surface-variant":           "#404940",
		"on-surface-variant":        "#BFC9BD",
		"outline":                   "#899388",
		"outline-variant":           "#404940",
		"inverse-surface":           "#E0E3E5",
		"inverse-on-surface":        "#2D3133",
		"inverse-primary":           "#1F6C3A",
	}

	for k, want := range wantLight {
		if got := light[k]; got != want {
			t.Errorf("light --%s = %q, want %q", k, got, want)
		}
	}
	for k, want := range wantDark {
		if got := dark[k]; got != want {
			t.Errorf("dark --%s = %q, want %q", k, got, want)
		}
	}

	requiredSnippets := []string{
		"--shadow-card:",
		"--shadow-drawer:",
		"--space-1: 4px;",
		"--space-4: 16px;",
		"--space-6: 24px;",
		"--radius-xs: 4px;",
		"--radius-sm: 6px;",
		"--radius-md: 10px;",
		"--radius-lg: 14px;",
		"--radius-full: 9999px;",
		"--motion-state: 120ms ease-out;",
		"--motion-drawer-enter: 220ms cubic-bezier(0.2, 0, 0, 1);",
		"--motion-drawer-exit: 150ms cubic-bezier(0.3, 0, 1, 1);",
		"prefers-reduced-motion: reduce",
	}
	for _, want := range requiredSnippets {
		if !strings.Contains(css, want) {
			t.Errorf("tokens.css missing required token/rule %q", want)
		}
	}

	m := reRailWidthPx.FindStringSubmatch(css)
	if len(m) != 2 {
		t.Fatalf("tokens.css missing --rail-width in px")
	}
	railPx, err := strconv.Atoi(m[1])
	if err != nil || railPx <= 0 || railPx > 80 {
		t.Errorf("--rail-width = %q, want 1..80px", m[1])
	}
}

func TestTokensWCAGContrast(t *testing.T) {
	if r := contrastRatio("#000000", "#FFFFFF"); math.Abs(r-21.0) > 0.01 {
		t.Fatalf("oracle contrast(#000000, #FFFFFF) = %.2f, want 21.00", r)
	}
	if r := contrastRatio("#777777", "#FFFFFF"); r >= 4.5 {
		t.Fatalf("oracle contrast(#777777, #FFFFFF) = %.2f, want < 4.5", r)
	}

	raw, err := os.ReadFile(filepath.Join("dist", "tokens.css"))
	if err != nil {
		t.Fatalf("read web/dist/tokens.css: %v", err)
	}
	light, dark := parseThemeBlocks(string(raw))

	textPairs := [][2]string{
		{"primary", "on-primary"},
		{"primary-container", "on-primary-container"},
		{"primary-tint", "on-primary-tint"},
		{"secondary", "on-secondary"},
		{"secondary-container", "on-secondary-container"},
		{"tertiary", "on-tertiary"},
		{"tertiary-container", "on-tertiary-container"},
		{"error", "on-error"},
		{"error-container", "on-error-container"},
		{"surface", "on-surface"},
		{"surface-container-highest", "on-surface"},
		{"surface", "on-surface-variant"},
		{"surface-container-high", "on-surface-variant"},
		{"inverse-surface", "inverse-on-surface"},
		{"inverse-surface", "inverse-primary"},
	}
	strokePairs := [][2]string{
		{"surface", "outline"},
		{"surface-container-high", "outline"},
	}

	for themeName, palette := range map[string]map[string]string{"light": light, "dark": dark} {
		for _, pair := range textPairs {
			c1, c2 := palette[pair[0]], palette[pair[1]]
			if c1 == "" || c2 == "" {
				t.Fatalf("%s missing pair %v", themeName, pair)
			}
			if ratio := contrastRatio(c1, c2); ratio < 4.5 {
				t.Errorf("%s text contrast (%s=%s, %s=%s) = %.2f:1, want >= 4.5:1", themeName, pair[0], c1, pair[1], c2, ratio)
			}
		}
		for _, pair := range strokePairs {
			c1, c2 := palette[pair[0]], palette[pair[1]]
			if c1 == "" || c2 == "" {
				t.Fatalf("%s missing stroke pair %v", themeName, pair)
			}
			if ratio := contrastRatio(c1, c2); ratio < 3.0 {
				t.Errorf("%s stroke contrast (%s=%s, %s=%s) = %.2f:1, want >= 3.0:1", themeName, pair[0], c1, pair[1], c2, ratio)
			}
		}
	}
}

func TestUIArchitectureLinter(t *testing.T) {
	fixtures := []struct {
		name    string
		path    string
		src     string
		wantErr bool
	}{
		{name: "clean kit css", path: "kit.css", src: ".dg-card { background: var(--surface-container-low); box-shadow: var(--shadow-card); }", wantErr: false},
		{name: "raw hex in kit.css", path: "kit.css", src: ".dg-card { color: #ff0000; }", wantErr: true},
		{name: "1px solid in kit.css", path: "kit.css", src: ".dg-card { border: 1px solid var(--outline); }", wantErr: true},
		{name: "inline style in html", path: "index.html", src: `<div style="color:red"></div>`, wantErr: true},
		{name: "inline script in html", path: "index.html", src: `<script>alert(1)</script>`, wantErr: true},
		{name: "innerHTML in js", path: "kit.js", src: `node.innerHTML = text;`, wantErr: true},
		{name: "execCommand in js", path: "kit.js", src: `document.execCommand("copy");`, wantErr: true},
		{name: "unicode dingbat in js", path: "kit.js", src: "const arrow = \"\u2192\";", wantErr: true},
		{name: "kill-list DEMO", path: "kit.js", src: `const label = "DEMO";`, wantErr: true},
		{name: "kill-list nonexistent tmp", path: "kit.js", src: `const p = "/tmp/foo-nonexistent";`, wantErr: true},
	}
	for _, tc := range fixtures {
		t.Run("fixture/"+tc.name, func(t *testing.T) {
			errs := lintWebFile(tc.path, tc.src)
			if tc.wantErr && len(errs) == 0 {
				t.Errorf("expected lint error for %s, got none", tc.name)
			}
			if !tc.wantErr && len(errs) > 0 {
				t.Errorf("unexpected lint errors for %s: %v", tc.name, errs)
			}
		})
	}

	requiredFiles := []string{"tokens.css", "kit.css", "kit.js", "icons.js"}
	seen := map[string]bool{}
	err := filepath.WalkDir("dist", func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel("dist", path)
		seen[filepath.ToSlash(rel)] = true
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, msg := range lintWebFile(rel, string(data)) {
			t.Errorf("dist/%s: %s", rel, msg)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk web/dist: %v", err)
	}
	for _, f := range requiredFiles {
		if !seen[f] {
			t.Errorf("missing required Zone A0/A1 file web/dist/%s", f)
		}
	}
}

func TestZoneA1ExportsAndLayoutContract(t *testing.T) {
	kitJS, err := os.ReadFile(filepath.Join("dist", "kit.js"))
	if err != nil {
		t.Fatalf("read web/dist/kit.js: %v", err)
	}
	exported := map[string]bool{}
	for _, m := range reExportFunc.FindAllStringSubmatch(string(kitJS), -1) {
		exported[m[1]] = true
	}
	wantExports := []string{
		"AppShell", "Drawer", "Button", "Card", "Badge", "Tabs",
		"DisclosureCard", "Skeleton", "EmptyState", "Modal", "Snackbar",
		"CodeWell", "MarkdownView", "FileViewer",
	}
	for _, sym := range wantExports {
		if !exported[sym] {
			t.Errorf("web/dist/kit.js missing exported primitive %q", sym)
		}
	}

	kitSrc := string(kitJS)
	if strings.Contains(kitSrc, "dg-rail-brand") {
		t.Errorf("web/dist/kit.js must remove .dg-rail-brand from AppShell")
	}
	if fvIdx := strings.Index(kitSrc, "export function FileViewer("); fvIdx >= 0 {
		fvBlock := kitSrc[fvIdx:]
		for _, want := range []string{"dg-fv", "dg-fv-bar", "dg-fv-body", "JsonView"} {
			if !strings.Contains(fvBlock, want) {
				t.Errorf("web/dist/kit.js FileViewer missing %q", want)
			}
		}
		if !regexp.MustCompile(`label\s*:\s*"Copy"`).MatchString(fvBlock) || !regexp.MustCompile(`variant\s*:\s*"ghost"`).MatchString(fvBlock) {
			t.Errorf("web/dist/kit.js FileViewer must render a ghost Copy button")
		}
		if !regexp.MustCompile(`bare\s*:\s*true`).MatchString(fvBlock) {
			t.Errorf("web/dist/kit.js FileViewer must pass bare: true to JsonView")
		}
	}

	iconsJS, err := os.ReadFile(filepath.Join("dist", "icons.js"))
	if err != nil {
		t.Fatalf("read web/dist/icons.js: %v", err)
	}
	iconsSrc := string(iconsJS)
	if !strings.Contains(iconsSrc, "http://www.w3.org/2000/svg") || !strings.Contains(iconsSrc, "createElementNS") {
		t.Errorf("web/dist/icons.js must construct inline SVG via createElementNS")
	}
	iconSet := map[string]bool{}
	for _, m := range reIconKey.FindAllStringSubmatch(iconsSrc, -1) {
		iconSet[m[1]] = true
	}
	for _, name := range []string{"shield", "close", "chevron-right", "copy", "check", "sun", "moon", "alert-triangle", "folder", "folder-open", "file"} {
		if !iconSet[name] {
			t.Errorf("web/dist/icons.js missing required vector icon %q", name)
		}
	}

	kitCSS, err := os.ReadFile(filepath.Join("dist", "kit.css"))
	if err != nil {
		t.Fatalf("read web/dist/kit.css: %v", err)
	}
	css := string(kitCSS)
	if strings.Contains(css, ".dg-rail-brand") {
		t.Errorf("web/dist/kit.css must remove .dg-rail-brand rules")
	}
	for _, want := range []string{
		".dg-rail", ".dg-drawer", ".dg-scrim", ".dg-btn--primary",
		".dg-btn--secondary", ".dg-btn--tonal", ".dg-btn--ghost", ".dg-btn--icon",
		".dg-card", ".dg-disclosure", "tabular-nums",
		".dg-fv", ".dg-fv-bar", ".dg-fv-body", ".dg-fv-pre",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("web/dist/kit.css missing required selector/property %q", want)
		}
	}
}

func TestOverlayRemovesKeydownListenerOnAllClosePaths(t *testing.T) {
	kitJS, err := os.ReadFile(filepath.Join("dist", "kit.js"))
	if err != nil {
		t.Fatalf("read web/dist/kit.js: %v", err)
	}
	src := string(kitJS)
	start := strings.Index(src, "function overlay(")
	end := strings.Index(src, "export function Drawer(")
	if start < 0 || end <= start {
		t.Fatalf("could not locate overlay() in web/dist/kit.js")
	}
	body := src[start:end]

	closeStart := strings.Index(body, "const close = () => {")
	if closeStart < 0 {
		t.Fatalf("overlay() must define block close handler")
	}
	closeEnd := strings.Index(body[closeStart:], "};")
	if closeEnd < 0 {
		t.Fatalf("could not locate end of close handler in overlay()")
	}
	closeBody := body[closeStart : closeStart+closeEnd]

	if !strings.Contains(closeBody, `document.removeEventListener("keydown", onKey)`) {
		t.Errorf("overlay close() must remove keydown listener on every close path")
	}
	if !strings.Contains(closeBody, "if (closed) return;") {
		t.Errorf("overlay close() must guard against double-close")
	}
	if !strings.Contains(body, `if (ev.key === "Escape") close()`) {
		t.Errorf("overlay onKey must delegate Escape to close()")
	}
	if !strings.Contains(body, `icon: "close", ariaLabel: "Close", onClick: close`) {
		t.Errorf("overlay close button must invoke close()")
	}
	if !strings.Contains(body, `dg-scrim", onClick: close`) {
		t.Errorf("overlay scrim click must invoke close()")
	}
}
