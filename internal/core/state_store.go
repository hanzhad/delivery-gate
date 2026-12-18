package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

var (
	safeSlugRe              = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
	isPathLinkCheck         = IsPathLink
	isMergeLockPIDAlive     = defaultIsMergeLockPIDAlive
	mergeLockStaleTTL       = 120 * time.Second
	mergeLockDefaultTimeout = 30 * time.Second
	mergeLockMu             sync.Mutex
	mergeLocks              = map[string]chan struct{}{}
)

type mergeLockMeta struct {
	PID       int    `json:"pid"`
	CreatedAt int64  `json:"created_at"`
	Token     string `json:"token"`
}

func defaultIsMergeLockPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	if pid == os.Getpid() {
		return true
	}
	if runtime.GOOS == "windows" {
		p, err := os.FindProcess(pid)
		if err != nil {
			return false
		}
		_ = p.Release()
		return true
	}
	if _, err := os.Stat("/proc/self"); err == nil {
		if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

func isStaleMergeLock(lockPath string, now time.Time, staleTTL time.Duration) bool {
	info, err := os.Lstat(lockPath)
	if err != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		return false
	}
	if len(raw) == 1 {
		return true
	}
	age := now.Sub(info.ModTime())
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return age >= time.Second
	}
	var meta mergeLockMeta
	if json.Unmarshal(trimmed, &meta) != nil || meta.PID <= 0 || meta.CreatedAt <= 0 {
		return age >= time.Second
	}
	if staleTTL > 0 && now.Unix()-meta.CreatedAt >= int64(staleTTL.Seconds()) {
		return true
	}
	return !isMergeLockPIDAlive(meta.PID)
}

func mergeLockToken() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%d-%s", os.Getpid(), hex.EncodeToString(b[:]))
}

// StateStoreError reports state persistence, validation, or symlink errors.
type StateStoreError struct {
	Message string
	Err     error
}

func (e *StateStoreError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %v", e.Message, e.Err)
	}
	return e.Message
}
func (e *StateStoreError) Unwrap() error   { return e.Err }
func storeErr(msg string, err error) error { return &StateStoreError{Message: msg, Err: err} }
func stateSHA256(a, b string) string {
	s := sha256.Sum256([]byte(a + "\n" + b))
	return hex.EncodeToString(s[:])
}

// IsPathLink reports whether path is a symbolic link or irregular reparse point.
func IsPathLink(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0
}

func stateSlug(v string) (string, error) {
	s := strings.Trim(strings.ReplaceAll(safeSlugRe.ReplaceAllString(strings.TrimSpace(v), "__"), "..", "_"), "._")
	if s == "" {
		return "", storeErr(fmt.Sprintf("bad key:%q", v), nil)
	}
	return s, nil
}

func noPathLinks(paths ...string) error {
	for _, p := range paths {
		if isPathLinkCheck(p) {
			return storeErr("symlink:"+p, nil)
		}
	}
	return nil
}

// CircuitBreakerFilter selects matching circuit breaker records.
type CircuitBreakerFilter struct {
	Repo, Branch, WorkspaceID string
	PR                        *int
	TaskIDs                   []string
}

// StateStore manages atomic 0600 JSON state records and merge locks.
type StateStore struct {
	StateDir, ReceiptsDir, BreakersDir, EvalsDir string
	LocksDir, SessionRootsDir, OwnerOverridesDir string
}

// NewStateStore constructs a StateStore rooted at stateDir.
func NewStateStore(stateDir string) *StateStore {
	j := func(n string) string { return filepath.Join(stateDir, n) }
	return &StateStore{stateDir, j("gate-receipts"), j("circuit-breakers"), j("gate-evals"), j("merge-locks"), j("session-roots"), j("owner-overrides")}
}

func (s *StateStore) prep(path string) error {
	dir := filepath.Dir(path)
	if err := noPathLinks(s.StateDir, dir, path); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return storeErr("mkdir failed", err)
	}
	_ = os.Chmod(dir, 0o700)
	return noPathLinks(dir, path)
}
func (s *StateStore) writeJSON(path string, data any) (string, error) {
	if err := s.prep(path); err != nil {
		return "", err
	}
	payload, err := json.Marshal(data)
	if err != nil {
		return "", storeErr("marshal failed", err)
	}
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	tmp := filepath.Join(filepath.Dir(path), fmt.Sprintf(".t-%d-%s", os.Getpid(), hex.EncodeToString(rnd[:])))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", storeErr("open temp failed", err)
	}
	_ = f.Chmod(0o600)
	_, wErr := f.Write(append(payload, '\n'))
	if err := errors.Join(wErr, f.Sync(), f.Close()); err != nil {
		_ = os.Remove(tmp)
		return "", storeErr("write temp failed", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return "", storeErr("replace target failed", err)
	}
	return path, nil
}
func (s *StateStore) readJSON(path string, target any) (bool, error) {
	if err := noPathLinks(s.StateDir, filepath.Dir(path), path); err != nil {
		return false, err
	}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) || (err == nil && info.IsDir()) {
		return false, nil
	}
	if err != nil {
		return false, storeErr("stat failed", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, storeErr("corrupt", err)
	}
	trimmed := bytes.TrimSpace(raw)
	var obj map[string]any
	if len(trimmed) == 0 || trimmed[0] != '{' || json.Unmarshal(trimmed, &obj) != nil || obj == nil {
		return false, storeErr("corrupt json", nil)
	}
	if err := json.Unmarshal(trimmed, target); err != nil {
		return false, storeErr("bad record", err)
	}
	return true, nil
}
func readRecord[T any](s *StateStore, path string) (*T, error) {
	var rec T
	if ok, err := s.readJSON(path, &rec); err != nil || !ok {
		return nil, err
	}
	return &rec, nil
}

// ReceiptPath, EvalReceiptPath, StagingPath, OwnerOverridePath, BreakerPath, and SessionRootPath compute record paths.
func (s *StateStore) ReceiptPath(repo, headSHA string) string {
	return filepath.Join(s.ReceiptsDir, stateSHA256(repo, headSHA)+".json")
}
func (s *StateStore) EvalReceiptPath(repo string, pr int, headSHA string) string {
	return filepath.Join(s.EvalsDir, stateSHA256(fmt.Sprintf("%s#%d", repo, pr), strings.ToLower(headSHA))+".json")
}
func (s *StateStore) StagingPath(repo, branch string) string {
	return filepath.Join(s.ReceiptsDir, "staging-"+stateSHA256(repo, branch)+".json")
}
func (s *StateStore) OwnerOverridePath(repo string, pr int, headSHA, sessionSHA256 string) string {
	return filepath.Join(s.OwnerOverridesDir, stateSHA256(fmt.Sprintf("%s#%d#%s", repo, pr, sessionSHA256), strings.ToLower(headSHA))+".json")
}
func (s *StateStore) BreakerPath(repo string, pr int) (string, error) {
	slug, err := stateSlug(repo)
	if err != nil {
		return "", err
	}
	return filepath.Join(s.BreakersDir, fmt.Sprintf("%s--pr-%d.json", slug, pr)), nil
}
func (s *StateStore) SessionRootPath(sessionID string) (string, error) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return "", storeErr("empty session_id", nil)
	}
	sum := sha256.Sum256([]byte(sid))
	return filepath.Join(s.SessionRootsDir, hex.EncodeToString(sum[:])+".json"), nil
}

// Save and Read methods persist and load typed gate records atomically.
func (s *StateStore) SaveReceipt(r GateReceipt) (string, error) {
	return s.writeJSON(s.ReceiptPath(r.Repo, r.HeadSHA), r)
}
func (s *StateStore) ReadReceipt(repo, headSHA string) (*GateReceipt, error) {
	return readRecord[GateReceipt](s, s.ReceiptPath(repo, headSHA))
}
func (s *StateStore) SaveEvalReceipt(r GateEvalRecord) (string, error) {
	return s.writeJSON(s.EvalReceiptPath(r.Repo, r.PR, r.HeadSHA), r)
}
func (s *StateStore) ReadEvalReceipt(repo string, pr int, headSHA string) (*GateEvalRecord, error) {
	return readRecord[GateEvalRecord](s, s.EvalReceiptPath(repo, pr, headSHA))
}
func (s *StateStore) SaveOwnerOverride(r OwnerOverrideRecord) (string, error) {
	return s.writeJSON(s.OwnerOverridePath(r.Repo, r.PR, r.HeadSHA, r.SessionSHA256), r)
}
func (s *StateStore) ReadOwnerOverride(repo string, pr int, headSHA, sessionSHA256 string) (*OwnerOverrideRecord, error) {
	return readRecord[OwnerOverrideRecord](s, s.OwnerOverridePath(repo, pr, headSHA, sessionSHA256))
}
func (s *StateStore) SaveStaging(r StagingRecord) (string, error) {
	return s.writeJSON(s.StagingPath(r.Repo, r.StagingBranch), r)
}
func (s *StateStore) ReadStaging(repo, branch string) (*StagingRecord, error) {
	return readRecord[StagingRecord](s, s.StagingPath(repo, branch))
}
func (s *StateStore) DeleteOwnerOverride(repo string, pr int, headSHA, sessionSHA256 string) (bool, error) {
	p := s.OwnerOverridePath(repo, pr, headSHA, sessionSHA256)
	if err := noPathLinks(s.StateDir, filepath.Dir(p), p); err != nil {
		return false, err
	}
	if err := os.Remove(p); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, storeErr("remove failed", err)
	}
	return true, nil
}
func (s *StateStore) SaveCircuitBreaker(r CircuitBreakerRecord) (string, error) {
	p, err := s.BreakerPath(r.Repo, r.PR)
	if err != nil {
		return "", err
	}
	return s.writeJSON(p, r)
}
func (s *StateStore) SaveSessionRoot(sessionID, rootSessionID string) (string, error) {
	rid := strings.TrimSpace(rootSessionID)
	if rid == "" {
		return "", storeErr("empty root_session_id", nil)
	}
	p, err := s.SessionRootPath(sessionID)
	if err != nil {
		return "", err
	}
	return s.writeJSON(p, map[string]any{"schema": 1, "session_sha256": strings.TrimSuffix(filepath.Base(p), ".json"), "root_session_id": rid})
}
func (s *StateStore) ReadSessionRoot(sessionID string) (string, bool, error) {
	p, err := s.SessionRootPath(sessionID)
	if err != nil {
		return "", false, err
	}
	var raw map[string]any
	if ok, err := s.readJSON(p, &raw); err != nil || !ok {
		return "", false, err
	}
	val, _ := raw["root_session_id"].(string)
	val = strings.TrimSpace(val)
	return val, val != "", nil
}

type breakerEntry struct {
	path string
	rec  CircuitBreakerRecord
}

func (s *StateStore) listBreakerEntries(f *CircuitBreakerFilter) ([]breakerEntry, error) {
	if err := noPathLinks(s.StateDir, s.BreakersDir); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(s.BreakersDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, storeErr("read breakers dir failed", err)
	}
	var out []breakerEntry
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p := filepath.Join(s.BreakersDir, e.Name())
		rec, err := readRecord[CircuitBreakerRecord](s, p)
		if err != nil {
			return nil, err
		}
		if rec == nil {
			continue
		}
		if f != nil {
			if f.Repo != "" && rec.Repo != f.Repo {
				continue
			}
			hit := (f.PR != nil && rec.PR == *f.PR) || (f.Branch != "" && rec.Branch == f.Branch) || (f.WorkspaceID != "" && rec.WorkspaceID == f.WorkspaceID)
			for i := 0; !hit && rec.TaskID != "" && i < len(f.TaskIDs); i++ {
				hit = f.TaskIDs[i] == rec.TaskID
			}
			if !hit {
				continue
			}
		}
		out = append(out, breakerEntry{path: p, rec: *rec})
	}
	return out, nil
}

// ListCircuitBreakers, FindCircuitBreaker, and ClearCircuitBreakers query and remove circuit breakers.
func (s *StateStore) ListCircuitBreakers() ([]CircuitBreakerRecord, error) {
	entries, err := s.listBreakerEntries(nil)
	if err != nil {
		return nil, err
	}
	out := make([]CircuitBreakerRecord, len(entries))
	for i, e := range entries {
		out[i] = e.rec
	}
	return out, nil
}
func (s *StateStore) FindCircuitBreaker(filter CircuitBreakerFilter) (*CircuitBreakerRecord, error) {
	entries, err := s.listBreakerEntries(&filter)
	if err != nil || len(entries) == 0 {
		return nil, err
	}
	return &entries[0].rec, nil
}
func (s *StateStore) ClearCircuitBreakers(filter CircuitBreakerFilter) ([]CircuitBreakerRecord, error) {
	entries, err := s.listBreakerEntries(&filter)
	if err != nil {
		return nil, err
	}
	out := make([]CircuitBreakerRecord, 0, len(entries))
	for _, e := range entries {
		if err := noPathLinks(s.StateDir, filepath.Dir(e.path), e.path); err != nil {
			return nil, err
		}
		if err := os.Remove(e.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, storeErr("remove breaker failed", err)
		}
		out = append(out, e.rec)
	}
	return out, nil
}

// MergeLock acquires an exclusive lockfile for repo and branch.
func (s *StateStore) MergeLock(ctx context.Context, repo, branch string) (string, func() error, error) {
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	if branch == "" {
		branch = "default"
	}
	rSlug, rErr := stateSlug(repo)
	bSlug, bErr := stateSlug(branch)
	if err := errors.Join(rErr, bErr); err != nil {
		return "", nil, err
	}
	lockPath := filepath.Join(s.LocksDir, fmt.Sprintf("%s--%s.lock", rSlug, bSlug))
	if err := s.prep(lockPath); err != nil {
		return "", nil, err
	}
	absKey := lockPath
	if a, err := filepath.Abs(lockPath); err == nil {
		absKey = a
	}
	mergeLockMu.Lock()
	ch := mergeLocks[absKey]
	if ch == nil {
		ch = make(chan struct{}, 1)
		mergeLocks[absKey] = ch
	}
	mergeLockMu.Unlock()
	lockCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && mergeLockDefaultTimeout > 0 {
		lockCtx, cancel = context.WithTimeout(ctx, mergeLockDefaultTimeout)
		defer cancel()
	}
	select {
	case ch <- struct{}{}:
	case <-lockCtx.Done():
		if ctx.Err() != nil {
			return "", nil, ctx.Err()
		}
		return "", nil, storeErr("BLOCKED_INFRA: merge lock acquire timeout", lockCtx.Err())
	}
	token := mergeLockToken()
	for {
		if err := createMergeLockFile(lockPath, token); err == nil {
			break
		} else if !errors.Is(err, os.ErrExist) {
			<-ch
			return "", nil, storeErr("lock acquire failed", err)
		}
		if isStaleMergeLock(lockPath, time.Now(), mergeLockStaleTTL) {
			if acquired, err := tryReclaimMergeLock(lockPath, token, mergeLockStaleTTL); err != nil {
				<-ch
				return "", nil, storeErr("lock acquire failed", err)
			} else if acquired {
				break
			}
		}
		select {
		case <-lockCtx.Done():
			<-ch
			if ctx.Err() != nil {
				return "", nil, ctx.Err()
			}
			return "", nil, storeErr("BLOCKED_INFRA: merge lock acquire timeout", lockCtx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	var once sync.Once
	return lockPath, func() error {
		var rmErr error
		once.Do(func() {
			shouldRemove := true
			if raw, err := os.ReadFile(lockPath); err == nil {
				var cur mergeLockMeta
				if json.Unmarshal(bytes.TrimSpace(raw), &cur) == nil && cur.Token != "" && cur.Token != token {
					shouldRemove = false
				}
			}
			if shouldRemove {
				if err := os.Remove(lockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
					rmErr = storeErr("lock release failed", err)
				}
			}
			<-ch
		})
		return rmErr
	}, nil
}

func createMergeLockFile(lockPath, token string) error {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	payload, _ := json.Marshal(mergeLockMeta{PID: os.Getpid(), CreatedAt: time.Now().Unix(), Token: token})
	_, wErr := f.Write(payload)
	_ = f.Chmod(0o600)
	cErr := f.Close()
	if wErr != nil {
		_ = os.Remove(lockPath)
		return wErr
	}
	return cErr
}

// tryReclaimMergeLock serializes stale lock removal behind an exclusive .reclaim sentinel
// and re-validates staleness before unlinking so a concurrent contender cannot delete a fresh lock.
func tryReclaimMergeLock(lockPath, token string, staleTTL time.Duration) (bool, error) {
	reclaimPath := lockPath + ".reclaim"
	rf, err := os.OpenFile(reclaimPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			if info, sErr := os.Lstat(reclaimPath); sErr == nil && !info.IsDir() && info.Mode()&os.ModeSymlink == 0 && time.Since(info.ModTime()) >= 5*time.Second {
				_ = os.Remove(reclaimPath)
			}
			return false, nil
		}
		return false, err
	}
	_ = rf.Close()
	defer func() { _ = os.Remove(reclaimPath) }()
	if !isStaleMergeLock(lockPath, time.Now(), staleTTL) {
		return false, nil
	}
	if err := os.Remove(lockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err := createMergeLockFile(lockPath, token); err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}
