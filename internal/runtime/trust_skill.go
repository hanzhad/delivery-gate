package runtime

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/hanzhad/delivery-gate/internal/core"
)

const (
	// SkillMaxAgentsMDBytes is the maximum size of AGENTS.md in a pure skill app (24 KiB).
	SkillMaxAgentsMDBytes = 24 * 1024
	// SkillMaxStaticFileBytes is the maximum size of a single static file under references/, templates/, or assets/ (512 KiB).
	SkillMaxStaticFileBytes = 512 * 1024
	// SkillMaxTotalStaticBytes is the maximum total size of static files per pure skill app (2 MiB).
	SkillMaxTotalStaticBytes = 2 * 1024 * 1024
)

var (
	skillTopFiles = rtSet("app.json README.md SKILL.md AGENTS.md")
	skillTopDirs  = rtSet("references templates assets")
	skillBadExts  = rtSet(".sh .bash .zsh .ps1 .bat .cmd .exe .dll .so .dylib .py .pyc .js .mjs .cjs .ts .rb .pl .php .go .rs .wasm .bin")
	skillBadMagic = [][]byte{
		[]byte("#!"),
		{0x7f, 'E', 'L', 'F'},
		{'M', 'Z'},
		{0xfe, 0xed, 0xfa, 0xce},
		{0xfe, 0xed, 0xfa, 0xcf},
		{0xcf, 0xfa, 0xed, 0xfe},
		{0xca, 0xfe, 0xba, 0xbe},
	}
)

func isPureSkillManifest(m map[string]any) bool {
	if m == nil {
		return false
	}
	if strings.TrimSpace(strVal(m["kind"])) == "skill" {
		return true
	}
	prov := toStringSlice(m["provides"])
	return len(prov) > 0 && !slices.ContainsFunc(prov, func(r string) bool { return r != "skill" })
}

func isDeclarativeOnlyGuard(m map[string]any) bool {
	if m == nil || isPureSkillManifest(m) {
		return false
	}
	if len(toStringSlice(m["command"])) > 0 || strings.TrimSpace(strVal(m["entrypoint"])) != "" {
		return false
	}
	gd, _ := m["guard"].(map[string]any)
	rules, _ := gd["ask_rules"].([]any)
	barriers, _ := gd["barriers"].([]any)
	return len(rules) > 0 || len(barriers) > 0
}

func validatePureSkillManifest(m map[string]any, l string) error {
	kind := strings.TrimSpace(strVal(m["kind"]))
	prov := toStringSlice(m["provides"])
	if kind == "skill" && slices.ContainsFunc(prov, func(r string) bool { return r != "skill" }) {
		return trustErr("TRUST_ERROR", l+"pure skill app cannot combine executable roles", nil)
	}
	if !isPureSkillManifest(m) {
		return nil
	}
	if v, has := m["command"]; has && v != nil {
		return trustErr("TRUST_ERROR", l+"pure skill app forbids command", nil)
	}
	if v, has := m["entrypoint"]; has && v != nil && strings.TrimSpace(strVal(v)) != "" {
		return trustErr("TRUST_ERROR", l+"pure skill app forbids entrypoint", nil)
	}
	if v, has := m["artifacts"]; has && v != nil {
		arts, ok := v.(map[string]any)
		if !ok || len(arts) > 0 {
			return trustErr("TRUST_ERROR", l+"pure skill app forbids artifacts", nil)
		}
	}
	for _, k := range []string{"default_hooks", "mcp_tools", "guard", "capabilities"} {
		if v, has := m[k]; has && v != nil {
			return trustErr("TRUST_ERROR", l+"pure skill app forbids "+k, nil)
		}
	}
	for _, k := range []string{"env_allowlist", "env_prefixes"} {
		if len(toStringSlice(m[k])) > 0 {
			return trustErr("TRUST_ERROR", l+"pure skill app forbids "+k, nil)
		}
	}
	return nil
}

// ValidateSkillTree enforces the zero-code file tree boundary for a pure skill app directory.
func ValidateSkillTree(root string) error {
	if core.IsPathLink(root) {
		return trustErr("TAMPER_DETECTED", "symlink:"+root, nil)
	}
	st, err := os.Stat(root)
	if err != nil || !st.IsDir() {
		return trustErr("TRUST_ERROR", "missing skill directory:"+root, err)
	}
	hasDoc := false
	var totalStatic int64
	walkErr := filepath.WalkDir(root, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return trustErr("TAMPER_DETECTED", "walk:"+p, werr)
		}
		if p == root {
			return nil
		}
		if core.IsPathLink(p) || d.Type()&os.ModeSymlink != 0 {
			return trustErr("TAMPER_DETECTED", "symlink:"+p, nil)
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return trustErr("TAMPER_DETECTED", "rel:"+p, err)
		}
		relSlash := filepath.ToSlash(rel)
		if _, err := trustRel(relSlash, "skill"); err != nil {
			return err
		}
		parts := strings.Split(relSlash, "/")
		if d.IsDir() {
			if len(parts) == 1 && !skillTopDirs[parts[0]] {
				return trustErr("TRUST_ERROR", "forbidden skill directory:"+relSlash, nil)
			}
			return nil
		}
		fst, err := os.Lstat(p)
		if err != nil || !fst.Mode().IsRegular() {
			return trustErr("TAMPER_DETECTED", "non-regular file:"+relSlash, err)
		}
		if fst.Mode().Perm()&0o111 != 0 {
			return trustErr("TRUST_ERROR", "executable file forbidden in skill:"+relSlash, nil)
		}
		if len(parts) == 1 {
			if !skillTopFiles[parts[0]] {
				return trustErr("TRUST_ERROR", "forbidden skill file:"+relSlash, nil)
			}
		} else if !skillTopDirs[parts[0]] {
			return trustErr("TRUST_ERROR", "forbidden skill file:"+relSlash, nil)
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if skillBadExts[ext] {
			return trustErr("TRUST_ERROR", "forbidden script/binary extension in skill:"+relSlash, nil)
		}
		if relSlash == "AGENTS.md" && fst.Size() > SkillMaxAgentsMDBytes {
			return trustErr("TRUST_ERROR", "AGENTS.md exceeds 24 KiB limit", nil)
		}
		if len(parts) >= 2 {
			if fst.Size() > SkillMaxStaticFileBytes {
				return trustErr("TRUST_ERROR", "static file exceeds 512 KiB limit:"+relSlash, nil)
			}
			totalStatic += fst.Size()
			if totalStatic > SkillMaxTotalStaticBytes {
				return trustErr("TRUST_ERROR", "skill static files exceed 2 MiB total limit", nil)
			}
		}
		if err := checkSkillFileHeader(p, relSlash); err != nil {
			return err
		}
		if relSlash == "SKILL.md" || relSlash == "AGENTS.md" {
			hasDoc = true
		}
		return nil
	})
	if walkErr != nil {
		return walkErr
	}
	if !hasDoc {
		return trustErr("TRUST_ERROR", "pure skill app requires SKILL.md or AGENTS.md", nil)
	}
	return nil
}

func checkSkillFileHeader(p, relSlash string) error {
	f, err := os.Open(p)
	if err != nil {
		return trustErr("TAMPER_DETECTED", "read:"+relSlash, err)
	}
	defer func() { _ = f.Close() }()
	var hdr [4]byte
	n, err := io.ReadFull(f, hdr[:])
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return trustErr("TAMPER_DETECTED", "read:"+relSlash, err)
	}
	buf := hdr[:n]
	for _, magic := range skillBadMagic {
		if bytes.HasPrefix(buf, magic) {
			return trustErr("TRUST_ERROR", "forbidden shebang or binary header in skill:"+relSlash, nil)
		}
	}
	return nil
}
