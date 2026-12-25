package web_test

import (
	"strings"
	"testing"
)

func TestOverflowMenuDetachAndReplacementCleanup(t *testing.T) {
	kitSrc := readDistFile(t, "kit.js")
	declIdx := strings.Index(kitSrc, "export function OverflowMenu(")
	if declIdx < 0 {
		t.Fatalf("web/dist/kit.js must export function OverflowMenu")
	}
	braceRel := strings.Index(kitSrc[declIdx:], ") {")
	if braceRel < 0 {
		t.Fatalf("web/dist/kit.js OverflowMenu missing opening brace")
	}
	body, ok := extractBracedBlock(kitSrc, declIdx+braceRel+2)
	if !ok {
		t.Fatalf("web/dist/kit.js OverflowMenu has unterminated body")
	}

	if !strings.Contains(body, "wrap._dgMenuClose = () => close(false);") {
		t.Errorf("OverflowMenu must expose wrap._dgMenuClose = () => close(false); on .dg-menu-wrap")
	}

	onDocIdx := strings.Index(body, "const onDocClick = (ev) => {")
	if onDocIdx < 0 {
		t.Fatalf("OverflowMenu missing onDocClick handler")
	}
	onDocBody, ok := extractBracedBlock(body, onDocIdx+strings.Index(body[onDocIdx:], "{"))
	if !ok {
		t.Fatalf("OverflowMenu onDocClick has unterminated body")
	}
	if !strings.Contains(onDocBody, "!wrap.isConnected") || !strings.Contains(onDocBody, "close(false)") {
		t.Errorf("OverflowMenu onDocClick must call close(false) and return when !wrap.isConnected")
	}

	onKeyIdx := strings.Index(body, "const onKey = (ev) => {")
	if onKeyIdx < 0 {
		t.Fatalf("OverflowMenu missing onKey handler")
	}
	onKeyBody, ok := extractBracedBlock(body, onKeyIdx+strings.Index(body[onKeyIdx:], "{"))
	if !ok {
		t.Fatalf("OverflowMenu onKey has unterminated body")
	}
	if !strings.Contains(onKeyBody, "!wrap.isConnected") || !strings.Contains(onKeyBody, "close(false)") {
		t.Errorf("OverflowMenu onKey must call close(false) and return when !wrap.isConnected")
	}
	if !strings.Contains(onKeyBody, "close(true)") {
		t.Errorf("OverflowMenu onKey must call close(true) on Escape")
	}

	closeIdx := strings.Index(body, "function close(restoreFocus = false) {")
	if closeIdx < 0 {
		t.Fatalf("OverflowMenu must declare function close(restoreFocus = false)")
	}
	closeBody, ok := extractBracedBlock(body, closeIdx+strings.Index(body[closeIdx:], "{"))
	if !ok {
		t.Fatalf("OverflowMenu close() has unterminated body")
	}
	rmClickIdx := strings.Index(closeBody, `document.removeEventListener("click", onDocClick)`)
	rmKeyIdx := strings.Index(closeBody, `document.removeEventListener("keydown", onKey)`)
	openGuardIdx := strings.Index(closeBody, "if (!open) return;")
	if rmClickIdx < 0 || rmKeyIdx < 0 {
		t.Errorf("OverflowMenu close() must remove both click and keydown document listeners")
	}
	if openGuardIdx >= 0 && (rmClickIdx > openGuardIdx || rmKeyIdx > openGuardIdx) {
		t.Errorf("OverflowMenu close() must remove document listeners unconditionally before checking open state")
	}
	if !strings.Contains(closeBody, "if (restoreFocus && trigger.isConnected) trigger.focus();") {
		t.Errorf("OverflowMenu close() must guard trigger.focus() with restoreFocus && trigger.isConnected")
	}
}

func TestEntityInspectorClosesPriorOverflowMenu(t *testing.T) {
	src := readDistFile(t, "entity-inspector.js")
	if !strings.Contains(src, "let activeMenu = null;") {
		t.Errorf("EntityInspector must track activeMenu")
	}

	drawIdx := strings.Index(src, "const drawMenu = () => {")
	if drawIdx < 0 {
		t.Fatalf("EntityInspector missing drawMenu()")
	}
	drawBody, ok := extractBracedBlock(src, drawIdx+strings.Index(src[drawIdx:], "{"))
	if !ok {
		t.Fatalf("EntityInspector drawMenu() has unterminated body")
	}
	closeCallIdx := strings.Index(drawBody, "activeMenu._dgMenuClose()")
	overflowCallIdx := strings.Index(drawBody, "OverflowMenu(")
	setSlotIdx := strings.Index(drawBody, "U.set(menuSlot, activeMenu)")
	if closeCallIdx < 0 {
		t.Errorf("EntityInspector drawMenu() must invoke activeMenu._dgMenuClose() before replacement")
	}
	if overflowCallIdx < 0 || setSlotIdx < 0 {
		t.Fatalf("EntityInspector drawMenu() must assign OverflowMenu(...) to activeMenu and pass it to U.set(menuSlot, activeMenu)")
	}
	if closeCallIdx > overflowCallIdx || overflowCallIdx > setSlotIdx {
		t.Errorf("EntityInspector drawMenu() must close activeMenu before calling OverflowMenu() and replacing menuSlot")
	}
}
