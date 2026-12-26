package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultGCMinAge = 60 * time.Second
	StageGraceTTL   = 10 * time.Minute
)

type GCOptions struct {
	MinAge           time.Duration
	UncommittedPaths []string
	Now              time.Time
}
type GCResult struct{ Removed, Marked, Deferred []string }

func removeBestEffort(p string, res *GCResult) bool {
	_ = ClearReadonlyTree(p)
	if err := os.RemoveAll(p); err != nil {
		if isFileLockError(err) {
			res.Deferred = append(res.Deferred, p)
		}
		return false
	}
	res.Removed = append(res.Removed, p)
	return true
}
func gcItem(parent, p, revID string, live, isRev16 bool, minAge time.Duration, now time.Time, res *GCResult) {
	retire := filepath.Join(parent, ".retire-"+revID)
	if live {
		_ = os.Remove(retire)
		return
	}
	if st, err := os.Lstat(p); err != nil || (isRev16 && now.Sub(st.ModTime()) < StageGraceTTL) {
		return
	}
	if mst, merr := os.Lstat(retire); merr != nil {
		if f, cerr := os.OpenFile(retire, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); cerr == nil {
			_ = f.Close()
			res.Marked = append(res.Marked, p)
		}
	} else if now.Sub(mst.ModTime()) >= minAge && removeBestEffort(p, res) {
		_ = os.Remove(retire)
	}
}
func GCRevisions(homeDir string, opts GCOptions) GCResult {
	var res GCResult
	now, minAge := opts.Now, opts.MinAge
	if now.IsZero() {
		now = time.Now()
	}
	if minAge < 0 {
		minAge = DefaultGCMinAge
	}
	revsRoot := filepath.Join(homeDir, "revs")
	for _, up := range opts.UncommittedPaths {
		if rel, err := filepath.Rel(resolveAbs(revsRoot), resolveAbs(up)); err == nil && rel != "." && !strings.HasPrefix(rel, "..") && pathExists(up) {
			removeBestEffort(up, &res)
		}
	}
	snap, err := ReadAppsLockSnapshot(homeDir)
	if err != nil {
		return res
	}
	livePaths, liveLegacy := map[string]bool{}, map[string]bool{}
	for name, entRaw := range snap.raw["apps"].(map[string]any) {
		ent := entRaw.(map[string]any)
		if dir := strVal(ent["dir"]); dir != "" {
			livePaths[resolveAbs(filepath.Join(homeDir, filepath.FromSlash(dir)))] = true
		} else if strVal(ent["kind"]) != "presets" || len(ent["files"].(map[string]any)) > 0 {
			liveLegacy[name] = true
		}
	}
	for _, entRaw := range snap.raw["presets"].(map[string]any) {
		rel := strVal(entRaw.(map[string]any)["path"])
		abs := resolveAbs(filepath.Join(homeDir, filepath.FromSlash(rel)))
		livePaths[abs] = true
		if strings.HasSuffix(rel, "/preset.json") {
			livePaths[resolveAbs(filepath.Dir(abs))] = true
		}
		if parts := strings.SplitN(rel, "/", 3); parts[0] == "apps" && len(parts) >= 2 && parts[1] != "" {
			liveLegacy[parts[1]] = true
		}
	}
	isTmp := func(nm string) bool { return strings.HasPrefix(nm, ".stage-") || strings.HasPrefix(nm, ".tmp-") }
	scan := func(parent string) {
		for _, e := range dirEntries(parent) {
			nm, p := e.Name(), filepath.Join(parent, e.Name())
			if isTmp(nm) {
				if st, serr := os.Lstat(p); serr == nil && now.Sub(st.ModTime()) >= StageGraceTTL {
					removeBestEffort(p, &res)
				}
			} else if rev := strings.TrimSuffix(nm, ".json"); !strings.HasPrefix(nm, ".retire-") && trustRev16Re.MatchString(rev) {
				gcItem(parent, p, rev, livePaths[resolveAbs(p)], true, minAge, now, &res)
			}
		}
	}
	for _, ad := range dirEntries(filepath.Join(revsRoot, "apps")) {
		if ad.IsDir() {
			scan(filepath.Join(revsRoot, "apps", ad.Name()))
		}
	}
	for _, pd := range dirEntries(filepath.Join(revsRoot, "presets")) {
		for _, pr := range dirEntries(filepath.Join(revsRoot, "presets", pd.Name())) {
			if pd.IsDir() && pr.IsDir() {
				scan(filepath.Join(revsRoot, "presets", pd.Name(), pr.Name()))
			}
		}
	}
	legacyRoot := filepath.Join(homeDir, "apps")
	for _, e := range dirEntries(legacyRoot) {
		if e.IsDir() && !isTmp(e.Name()) && !strings.HasPrefix(e.Name(), ".retire-") {
			gcItem(legacyRoot, filepath.Join(legacyRoot, e.Name()), e.Name(), liveLegacy[e.Name()], false, minAge, now, &res)
		}
	}
	return res
}
func dirEntries(p string) []os.DirEntry { e, _ := os.ReadDir(p); return e }
