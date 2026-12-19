package core

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestStateStorePersistenceKeysAndPermissions(t *testing.T) {
	tmp := t.TempDir()
	root := filepath.Join(tmp, "state")
	store := NewStateStore(root)

	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state dir should not exist before first write, got err=%v", err)
	}

	shaA := strings.Repeat("a", 40)
	shaBase := strings.Repeat("b", 40)
	shaMerge := strings.Repeat("c", 40)
	sessSHA := strings.Repeat("0", 64)

	receipt := GateReceipt{
		Schema:         1,
		AllowRelease:   true,
		Status:         ReceiptStatusMerged,
		Repo:           "acme/example",
		PR:             42,
		HeadSHA:        shaA,
		BaseRef:        "main",
		MergeCommitOID: &shaMerge,
		RecordedAt:     "2026-12-13T00:00:00Z",
	}
	rPath, err := store.SaveReceipt(receipt)
	if err != nil {
		t.Fatalf("SaveReceipt: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(rPath)
		if err != nil {
			t.Fatalf("stat receipt: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("receipt mode = %o, want 0600", info.Mode().Perm())
		}
	}
	gotReceipt, err := store.ReadReceipt("acme/example", shaA)
	if err != nil {
		t.Fatalf("ReadReceipt: %v", err)
	}
	if gotReceipt == nil || !reflect.DeepEqual(*gotReceipt, receipt) {
		t.Errorf("ReadReceipt = %#v, want %#v", gotReceipt, receipt)
	}

	evalRec := GateEvalRecord{
		Schema:     1,
		Repo:       "acme/example",
		PR:         42,
		HeadSHA:    strings.ToUpper(shaA),
		Status:     "OK",
		RecordedAt: "2026-12-13T00:00:00Z",
	}
	if _, err := store.SaveEvalReceipt(evalRec); err != nil {
		t.Fatalf("SaveEvalReceipt: %v", err)
	}
	gotEval, err := store.ReadEvalReceipt("acme/example", 42, shaA)
	if err != nil {
		t.Fatalf("ReadEvalReceipt: %v", err)
	}
	if gotEval == nil || !reflect.DeepEqual(*gotEval, evalRec) {
		t.Errorf("ReadEvalReceipt = %#v, want %#v", gotEval, evalRec)
	}

	ovr := OwnerOverrideRecord{
		Schema:        1,
		ID:            "ovr-1",
		Repo:          "acme/example",
		PR:            42,
		HeadSHA:       shaA,
		SessionSHA256: sessSHA,
		Reason:        "confirm_owner",
		RecordedAt:    "2026-12-13T00:00:00Z",
	}
	if _, err := store.SaveOwnerOverride(ovr); err != nil {
		t.Fatalf("SaveOwnerOverride: %v", err)
	}
	gotOvr, err := store.ReadOwnerOverride("acme/example", 42, shaA, sessSHA)
	if err != nil {
		t.Fatalf("ReadOwnerOverride: %v", err)
	}
	if gotOvr == nil || !reflect.DeepEqual(*gotOvr, ovr) {
		t.Errorf("ReadOwnerOverride = %#v, want %#v", gotOvr, ovr)
	}
	deleted, err := store.DeleteOwnerOverride("acme/example", 42, shaA, sessSHA)
	if err != nil || !deleted {
		t.Fatalf("DeleteOwnerOverride = (%v, %v), want (true, nil)", deleted, err)
	}
	deletedAgain, err := store.DeleteOwnerOverride("acme/example", 42, shaA, sessSHA)
	if err != nil || deletedAgain {
		t.Fatalf("second DeleteOwnerOverride = (%v, %v), want (false, nil)", deletedAgain, err)
	}

	staging := StagingRecord{
		Schema:            1,
		Repo:              "acme/example",
		StagingBranch:     "feat/wave",
		DefaultBranch:     "main",
		InitialBaseOID:    shaBase,
		LatestVerifiedTip: shaA,
		VerifiedCommits:   []string{shaA},
		CreatedAt:         "2026-12-13T00:00:00Z",
	}
	sPath, err := store.SaveStaging(staging)
	if err != nil {
		t.Fatalf("SaveStaging: %v", err)
	}
	if !strings.HasPrefix(filepath.Base(sPath), "staging-") {
		t.Errorf("staging filename = %q, want prefix staging-", filepath.Base(sPath))
	}
	gotStaging, err := store.ReadStaging("acme/example", "feat/wave")
	if err != nil {
		t.Fatalf("ReadStaging: %v", err)
	}
	if gotStaging == nil || !reflect.DeepEqual(*gotStaging, staging) {
		t.Errorf("ReadStaging = %#v, want %#v", gotStaging, staging)
	}

	cb := CircuitBreakerRecord{
		Schema:        1,
		Repo:          "acme/example",
		PR:            42,
		Branch:        "feat/demo",
		WorkspaceID:   "ws-1",
		TaskID:        "ENG-7",
		SessionSHA256: sessSHA,
		FindingRounds: 3,
		TrippedAt:     "2026-12-13T00:00:00Z",
	}
	bPath, err := store.SaveCircuitBreaker(cb)
	if err != nil {
		t.Fatalf("SaveCircuitBreaker: %v", err)
	}
	if !strings.HasSuffix(filepath.Base(bPath), "--pr-42.json") {
		t.Errorf("breaker filename = %q, want suffix --pr-42.json", filepath.Base(bPath))
	}
	listed, err := store.ListCircuitBreakers()
	if err != nil || len(listed) != 1 || !reflect.DeepEqual(listed[0], cb) {
		t.Errorf("ListCircuitBreakers = (%#v, %v), want [%#v]", listed, err, cb)
	}
	found, err := store.FindCircuitBreaker(CircuitBreakerFilter{Repo: "acme/example", WorkspaceID: "ws-1"})
	if err != nil || found == nil || !reflect.DeepEqual(*found, cb) {
		t.Errorf("FindCircuitBreaker = (%#v, %v), want %#v", found, err, cb)
	}
	cleared, err := store.ClearCircuitBreakers(CircuitBreakerFilter{Repo: "acme/example", TaskIDs: []string{"ENG-7"}})
	if err != nil || len(cleared) != 1 {
		t.Errorf("ClearCircuitBreakers = (%#v, %v), want 1 cleared", cleared, err)
	}
	afterClear, err := store.ListCircuitBreakers()
	if err != nil || len(afterClear) != 0 {
		t.Errorf("ListCircuitBreakers after clear = (%#v, %v), want empty", afterClear, err)
	}
}

func TestStateStoreSessionRootsAndErrors(t *testing.T) {
	store := NewStateStore(filepath.Join(t.TempDir(), "state"))

	if _, err := store.SaveSessionRoot("   ", "root-1"); err == nil {
		t.Errorf("expected error for empty sessionID")
	}
	if _, err := store.SaveSessionRoot("sess-1", "   "); err == nil {
		t.Errorf("expected error for empty rootSessionID")
	}

	p, err := store.SaveSessionRoot("sess-1", "root-1")
	if err != nil {
		t.Fatalf("SaveSessionRoot: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat session root: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("session root mode = %o, want 0600", info.Mode().Perm())
		}
	}
	got, ok, err := store.ReadSessionRoot("sess-1")
	if err != nil || !ok || got != "root-1" {
		t.Fatalf("ReadSessionRoot = (%q, %v, %v), want (root-1, true, nil)", got, ok, err)
	}
	_, okMissing, err := store.ReadSessionRoot("missing-session")
	if err != nil || okMissing {
		t.Fatalf("ReadSessionRoot(missing) = (_, %v, %v), want false, nil", okMissing, err)
	}
}

func TestStateStoreRejectsCorruptJSONAndLinks(t *testing.T) {
	tmp := t.TempDir()
	store := NewStateStore(filepath.Join(tmp, "state"))
	shaA := strings.Repeat("a", 40)

	if err := os.MkdirAll(store.ReceiptsDir, 0o700); err != nil {
		t.Fatalf("mkdir receipts: %v", err)
	}
	badPath := store.ReceiptPath("acme/example", shaA)
	if err := os.WriteFile(badPath, []byte("{broken"), 0o600); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}
	if _, err := store.ReadReceipt("acme/example", shaA); err == nil {
		t.Errorf("expected StateStoreError for corrupt JSON")
	} else {
		var sse *StateStoreError
		if !errors.As(err, &sse) {
			t.Errorf("expected *StateStoreError, got %T", err)
		}
	}

	if err := os.WriteFile(badPath, []byte("[]"), 0o600); err != nil {
		t.Fatalf("write array JSON: %v", err)
	}
	if _, err := store.ReadReceipt("acme/example", shaA); err == nil {
		t.Errorf("expected StateStoreError for non-object JSON")
	}

	if err := os.Remove(badPath); err != nil {
		t.Fatalf("remove badPath: %v", err)
	}
	outside := filepath.Join(tmp, "outside.json")
	if err := os.WriteFile(outside, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	if err := os.Symlink(outside, badPath); err == nil {
		if !IsPathLink(badPath) {
			t.Errorf("IsPathLink(%q) = false, want true", badPath)
		}
		if _, err := store.ReadReceipt("acme/example", shaA); err == nil {
			t.Errorf("expected StateStoreError for symlinked receipt")
		}
	}

	origHook := isPathLinkCheck
	isPathLinkCheck = func(p string) bool {
		return p == store.ReceiptsDir
	}
	t.Cleanup(func() { isPathLinkCheck = origHook })

	if _, err := store.SaveReceipt(GateReceipt{Schema: 1, Repo: "acme/example", HeadSHA: shaA}); err == nil {
		t.Errorf("expected StateStoreError when ReceiptsDir is detected as link")
	}
	if _, err := store.ReadReceipt("acme/example", shaA); err == nil {
		t.Errorf("expected StateStoreError when reading through linked ReceiptsDir")
	}
}

func TestStateStoreMergeLockStaleReclaimAndTimeout(t *testing.T) {
	store := NewStateStore(filepath.Join(t.TempDir(), "state"))
	if err := os.MkdirAll(store.LocksDir, 0o700); err != nil {
		t.Fatalf("mkdir locks: %v", err)
	}
	lockPath := filepath.Join(store.LocksDir, "acme__example--main.lock")

	// Legacy 1-byte lock file is reclaimed immediately and replaced with JSON metadata.
	if err := os.WriteFile(lockPath, []byte{0}, 0o600); err != nil {
		t.Fatalf("write legacy lock: %v", err)
	}
	gotPath, release, err := store.MergeLock(context.Background(), "acme/example", "main")
	if err != nil {
		t.Fatalf("MergeLock over legacy 1-byte lock failed: %v", err)
	}
	if gotPath != lockPath {
		t.Errorf("lockPath = %q, want %q", gotPath, lockPath)
	}
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read acquired lock: %v", err)
	}
	var meta mergeLockMeta
	if err := json.Unmarshal(raw, &meta); err != nil || meta.PID != os.Getpid() || meta.CreatedAt <= 0 || meta.Token == "" {
		t.Errorf("acquired lock metadata invalid: %q (err=%v)", string(raw), err)
	}
	if err := release(); err != nil {
		t.Fatalf("release legacy lock: %v", err)
	}

	// Expired TTL lock file is reclaimed even if PID is alive.
	expired, _ := json.Marshal(mergeLockMeta{PID: os.Getpid(), CreatedAt: time.Now().Add(-10 * time.Minute).Unix(), Token: "old-ttl"})
	if err := os.WriteFile(lockPath, expired, 0o600); err != nil {
		t.Fatalf("write expired lock: %v", err)
	}
	_, release, err = store.MergeLock(context.Background(), "acme/example", "main")
	if err != nil {
		t.Fatalf("MergeLock over expired TTL lock failed: %v", err)
	}
	if err := release(); err != nil {
		t.Fatalf("release expired lock: %v", err)
	}

	// Fresh lock file owned by a dead PID is reclaimed immediately.
	origAlive := isMergeLockPIDAlive
	isMergeLockPIDAlive = func(pid int) bool { return pid != 999999 }
	t.Cleanup(func() { isMergeLockPIDAlive = origAlive })
	dead, _ := json.Marshal(mergeLockMeta{PID: 999999, CreatedAt: time.Now().Unix(), Token: "dead-pid"})
	if err := os.WriteFile(lockPath, dead, 0o600); err != nil {
		t.Fatalf("write dead-pid lock: %v", err)
	}
	_, release, err = store.MergeLock(context.Background(), "acme/example", "main")
	if err != nil {
		t.Fatalf("MergeLock over dead-pid lock failed: %v", err)
	}
	if err := release(); err != nil {
		t.Fatalf("release dead-pid lock: %v", err)
	}

	// Active fresh lock owned by a live PID is not stolen and times out with BLOCKED_INFRA.
	origTimeout := mergeLockDefaultTimeout
	mergeLockDefaultTimeout = 40 * time.Millisecond
	t.Cleanup(func() { mergeLockDefaultTimeout = origTimeout })
	live, _ := json.Marshal(mergeLockMeta{PID: os.Getpid(), CreatedAt: time.Now().Unix(), Token: "active-other"})
	if err := os.WriteFile(lockPath, live, 0o600); err != nil {
		t.Fatalf("write live lock: %v", err)
	}
	_, _, err = store.MergeLock(context.Background(), "acme/example", "main")
	if err == nil || !strings.Contains(err.Error(), "BLOCKED_INFRA") {
		t.Errorf("MergeLock over active live lock = %v, want BLOCKED_INFRA timeout", err)
	}

	// Reclaim race guard: tryReclaimMergeLock re-validates under .reclaim and never unlinks a fresh live lock.
	acquired, err := tryReclaimMergeLock(lockPath, "contender-b", mergeLockStaleTTL)
	if err != nil || acquired {
		t.Fatalf("tryReclaimMergeLock over fresh live lock = (%v, %v), want (false, nil)", acquired, err)
	}
	afterRaw, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("fresh live lock was unexpectedly removed: %v", err)
	}
	var afterMeta mergeLockMeta
	if err := json.Unmarshal(afterRaw, &afterMeta); err != nil || afterMeta.Token != "active-other" {
		t.Errorf("fresh live lock token = %q, want active-other", afterMeta.Token)
	}
}

func TestStateStoreMergeLockSerialization(t *testing.T) {
	store := NewStateStore(filepath.Join(t.TempDir(), "state"))
	ctx := context.Background()

	lockPath, unlock, err := store.MergeLock(ctx, "acme/example", "main")
	if err != nil {
		t.Fatalf("MergeLock: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(lockPath)
		if err != nil {
			t.Fatalf("stat lockPath: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("lockPath mode = %o, want 0600", info.Mode().Perm())
		}
	}

	var mu sync.Mutex
	var events []string
	started := make(chan struct{})
	entered := make(chan struct{})
	done := make(chan struct{})

	go func() {
		close(started)
		_, u2, err := store.MergeLock(ctx, "acme/example", "main")
		if err != nil {
			t.Errorf("second MergeLock: %v", err)
			close(done)
			return
		}
		mu.Lock()
		events = append(events, "g2_entered")
		mu.Unlock()
		close(entered)
		_ = u2()
		close(done)
	}()

	<-started
	runtime.Gosched()
	select {
	case <-entered:
		t.Fatalf("second MergeLock entered before first lock released")
	default:
	}
	mu.Lock()
	events = append(events, "g1_exit")
	mu.Unlock()
	if err := unlock(); err != nil {
		t.Fatalf("unlock: %v", err)
	}
	<-entered
	<-done

	mu.Lock()
	defer mu.Unlock()
	want := []string{"g1_exit", "g2_entered"}
	if !reflect.DeepEqual(events, want) {
		t.Errorf("events = %v, want %v", events, want)
	}
}

func TestStateStoreMergeLockRespectsContextCancellation(t *testing.T) {
	store := NewStateStore(filepath.Join(t.TempDir(), "state"))
	_, unlock, err := store.MergeLock(context.Background(), "acme/example", "main")
	if err != nil {
		t.Fatalf("first MergeLock: %v", err)
	}
	defer func() { _ = unlock() }()

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, u2, err := store.MergeLock(ctx, "acme/example", "main")
		if u2 != nil {
			_ = u2()
		}
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("contended MergeLock err = %v, want context.DeadlineExceeded", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("contended MergeLock blocked past context deadline")
	}

	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if _, _, err := store.MergeLock(canceledCtx, "acme/example", "other"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled MergeLock err = %v, want context.Canceled", err)
	}
}
