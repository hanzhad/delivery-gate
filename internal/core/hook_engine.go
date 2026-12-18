package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// HookDecision classifies a hook outcome as continue or tighten.
type HookDecision string

const (
	HookDecisionContinue HookDecision = "continue"
	HookDecisionTighten  HookDecision = "tighten"
)

var (
	hookProtectedStatuses = map[string]bool{
		"CIRCUIT_BREAKER": true,
		"PR_TOO_LARGE":    true,
		"HEAD_DRIFTED":    true,
		"MERGED":          true,
	}
	hookProtectedKeys = map[string]bool{
		"receipt_eligible":        true,
		"owner_causes":            true,
		"override_id":             true,
		"override_session_sha256": true,
		"weakening_overrides":     true,
		"circuit_breaker":         true,
	}
	activeHooksMu sync.Mutex
	activeHooks   []*AsyncHookHandle
)

// HookLatticeError reports an illegal verdict downgrade or protected override.
type HookLatticeError struct {
	Message string
}

func (e *HookLatticeError) Error() string { return e.Message }

// StageHookEvent carries lifecycle context into hook action callbacks.
type StageHookEvent struct {
	Stage       string
	When        string
	Repo        string
	ProjectRoot string
	WorkspaceID string
	Branch      string
	BaseBranch  string
	PRNumber    *int
	HeadSHA     string
	TaskID      string
	SessionID   string
	ReadOnly    bool
	Verdict     *GateVerdict
	Workspace   WorkspacePort
	Forge       ForgePort
	PR          *PRSnapshot
	Options     map[string]any
}

// HookOutcome represents the decision returned by a hook action.
type HookOutcome struct {
	Decision HookDecision
	Verdict  *GateVerdict
	Reason   string
}

// HookAction binds an executable hook callback with read-only metadata.
type HookAction struct {
	Fn       func(ctx context.Context, event StageHookEvent) (HookOutcome, error)
	Mutating bool
	ReadOnly *bool
}

// HookActionResolver resolves an (app, action) pair to an executable HookAction.
type HookActionResolver func(app, action string) (HookAction, error)

// HookDispatchOptions configures DispatchHooks execution.
type HookDispatchOptions struct {
	ActionResolver  HookActionResolver
	BaseVerdict     *GateVerdict
	BindingOptions  map[string]map[string]any
	TimeoutOverride time.Duration
}

// AsyncHookHandle tracks a bounded background hook execution.
type AsyncHookHandle struct {
	HookID  string
	Timeout time.Duration
	done    chan struct{}
	cancel  context.CancelFunc
	mu      sync.Mutex
	err     error
}

// Done returns a channel closed when the async hook completes.
func (h *AsyncHookHandle) Done() <-chan struct{} { return h.done }

// Err returns any error recorded by the async hook.
func (h *AsyncHookHandle) Err() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.err
}

// WaitOrReap waits up to timeout (or h.Timeout) for completion, then cancels.
func (h *AsyncHookHandle) WaitOrReap(timeout *time.Duration) {
	wait := h.Timeout
	if timeout != nil {
		wait = *timeout
		if wait < 0 {
			wait = 0
		}
	}
	if wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-h.done:
			return
		case <-timer.C:
		}
	} else {
		select {
		case <-h.done:
			return
		default:
		}
	}
	if h.cancel != nil {
		h.cancel()
	}
	select {
	case <-h.done:
	case <-time.After(50 * time.Millisecond):
	}
}

// HookDispatchResult aggregates hook execution, suppression, and tightening state.
type HookDispatchResult struct {
	OK           bool
	Outcome      HookOutcome
	Executed     []string
	Suppressed   []string
	Rejected     []string
	AsyncHandles []*AsyncHookHandle
	Error        string
}

// ReapAsyncHooks waits for or cancels every handle in handles.
func ReapAsyncHooks(handles []*AsyncHookHandle, timeout *time.Duration) {
	for _, h := range handles {
		if h != nil {
			h.WaitOrReap(timeout)
		}
	}
}

// ReapAllAsyncHooks drains active global handles and reaps them.
func ReapAllAsyncHooks(timeout time.Duration) {
	activeHooksMu.Lock()
	handles := activeHooks
	activeHooks = nil
	activeHooksMu.Unlock()
	ReapAsyncHooks(handles, &timeout)
}

func verdictRank(v GateVerdict) int {
	if v.ExitCode == 0 {
		if v.Status == "READY_NO_MERGE" {
			return 1
		}
		return 0
	}
	if v.Status == "PR_TOO_LARGE" {
		return 6
	}
	if v.Status == "CIRCUIT_BREAKER" {
		return 7
	}
	ranks := map[int]int{2: 2, 3: 3, 5: 5, 6: 8, 7: 9, 1: 10}
	if r, ok := ranks[v.ExitCode]; ok {
		return r
	}
	return 10
}

func hasProtectedCause(details map[string]any) bool {
	if details == nil {
		return false
	}
	switch causes := details["owner_causes"].(type) {
	case []string:
		for _, c := range causes {
			if c == "protected_paths" {
				return true
			}
		}
	case []any:
		for _, raw := range causes {
			if s, ok := raw.(string); ok && s == "protected_paths" {
				return true
			}
		}
	}
	return false
}

func isProtectedOwnerVerdict(v GateVerdict) bool {
	return v.Status == "NEEDS_OWNER" && (hasProtectedCause(v.Details) || strings.Contains(v.Reason, "protected:"))
}

// EnforceMonotonicVerdict ensures candidate only tightens base without leaking protected keys.
func EnforceMonotonicVerdict(base, candidate GateVerdict) (GateVerdict, error) {
	if hookProtectedStatuses[base.Status] || isProtectedOwnerVerdict(base) {
		return GateVerdict{}, &HookLatticeError{Message: fmt.Sprintf("protected verdict %s cannot be overridden", base.Status)}
	}
	if base.ExitCode != 0 && candidate.ExitCode == 0 {
		return GateVerdict{}, &HookLatticeError{Message: fmt.Sprintf("cannot lower exit_code %d to 0", base.ExitCode)}
	}
	if base.Status == "READY_NO_MERGE" && candidate.ExitCode == 0 && candidate.Status == "OK" {
		return GateVerdict{}, &HookLatticeError{Message: "cannot replace READY_NO_MERGE with OK"}
	}
	if !base.AllowAdmin && candidate.AllowAdmin {
		return GateVerdict{}, &HookLatticeError{Message: "cannot escalate allow_admin"}
	}
	if verdictRank(candidate) < verdictRank(base) {
		return GateVerdict{}, &HookLatticeError{Message: fmt.Sprintf("cannot downgrade %d|%s to %d|%s", base.ExitCode, base.Status, candidate.ExitCode, candidate.Status)}
	}
	if bElig, ok := base.Details["receipt_eligible"].(bool); ok && !bElig {
		if cElig, ok2 := candidate.Details["receipt_eligible"].(bool); ok2 && cElig {
			return GateVerdict{}, &HookLatticeError{Message: "cannot enable receipt_eligible"}
		}
	}
	safeDetails := make(map[string]any, len(candidate.Details)+len(base.Details))
	for k, v := range candidate.Details {
		if !hookProtectedKeys[k] {
			safeDetails[k] = v
		}
	}
	for k, v := range base.Details {
		safeDetails[k] = v
	}
	out := candidate
	out.Details = safeDetails
	return out, nil
}

func isHookMutating(opts map[string]any, act HookAction) bool {
	if m, ok := opts["mutating"].(bool); ok && m {
		return true
	}
	if ro, ok := opts["read_only"].(bool); ok && !ro {
		return true
	}
	if act.Mutating {
		return true
	}
	return act.ReadOnly != nil && !*act.ReadOnly
}

func normalizeHookOutcome(raw HookOutcome) (HookOutcome, error) {
	if raw.Decision == "" {
		raw.Decision = HookDecisionContinue
	}
	if raw.Decision != HookDecisionContinue && raw.Decision != HookDecisionTighten {
		return HookOutcome{}, fmt.Errorf("invalid hook decision: %q", raw.Decision)
	}
	if raw.Decision == HookDecisionTighten && raw.Verdict == nil {
		reason := raw.Reason
		if reason == "" {
			reason = "hook tightened"
		}
		raw.Verdict = &GateVerdict{ExitCode: 3, Status: "FIX_FINDINGS", AllowAdmin: false, Reason: reason}
	}
	return raw, nil
}

func resolveHookTimeout(h HookSpec, override time.Duration) time.Duration {
	if override > 0 {
		return override
	}
	if h.TimeoutSec > 0 {
		return time.Duration(h.TimeoutSec) * time.Second
	}
	return 30 * time.Second
}

func mergeHookOptions(eventOpts, bindingOpts, hookOpts map[string]any) map[string]any {
	merged := make(map[string]any, len(eventOpts)+len(bindingOpts)+len(hookOpts))
	for k, v := range eventOpts {
		merged[k] = v
	}
	for k, v := range bindingOpts {
		merged[k] = v
	}
	for k, v := range hookOpts {
		merged[k] = v
	}
	return merged
}

func spawnAsyncHook(ctx context.Context, label string, act HookAction, ev StageHookEvent, timeout time.Duration) *AsyncHookHandle {
	if timeout < time.Millisecond {
		timeout = time.Millisecond
	}
	hookCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	handle := &AsyncHookHandle{
		HookID:  label,
		Timeout: timeout,
		done:    make(chan struct{}),
		cancel:  cancel,
	}
	activeHooksMu.Lock()
	live := activeHooks[:0]
	for _, h := range activeHooks {
		select {
		case <-h.done:
		default:
			live = append(live, h)
		}
	}
	if len(live) > 63 {
		live = live[len(live)-63:]
	}
	activeHooks = append(live, handle)
	activeHooksMu.Unlock()

	go func() {
		defer close(handle.done)
		defer cancel()
		_, err := act.Fn(hookCtx, ev)
		if err != nil {
			handle.mu.Lock()
			if errors.Is(hookCtx.Err(), context.DeadlineExceeded) {
				handle.err = fmt.Errorf("async hook %s timed out", label)
			} else {
				handle.err = err
			}
			handle.mu.Unlock()
		}
	}()
	return handle
}

func runSyncHook(ctx context.Context, label string, act HookAction, ev StageHookEvent, timeout time.Duration) (HookOutcome, error) {
	if timeout < time.Millisecond {
		timeout = time.Millisecond
	}
	hookCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type syncRes struct {
		out HookOutcome
		err error
	}
	ch := make(chan syncRes, 1)
	go func() {
		out, err := act.Fn(hookCtx, ev)
		if err == nil {
			out, err = normalizeHookOutcome(out)
		}
		ch <- syncRes{out: out, err: err}
	}()

	select {
	case res := <-ch:
		if res.err != nil {
			if errors.Is(hookCtx.Err(), context.DeadlineExceeded) {
				return HookOutcome{}, fmt.Errorf("hook %s timed out after %v", label, timeout)
			}
			return HookOutcome{}, fmt.Errorf("hook %s failed: %v", label, res.err)
		}
		return res.out, nil
	case <-hookCtx.Done():
		if errors.Is(hookCtx.Err(), context.Canceled) {
			return HookOutcome{}, fmt.Errorf("hook %s canceled: %v", label, hookCtx.Err())
		}
		return HookOutcome{}, fmt.Errorf("hook %s timed out after %v", label, timeout)
	}
}

// DispatchHooks executes matching enabled hooks for a lifecycle event.
func DispatchHooks(ctx context.Context, hooks []HookSpec, event StageHookEvent, opts HookDispatchOptions) HookDispatchResult {
	if ctx == nil {
		ctx = context.Background()
	}
	var matching []HookSpec
	for _, h := range hooks {
		if h.Enabled && h.Stage == event.Stage && h.When == event.When {
			matching = append(matching, h)
		}
	}
	finalOutcome := HookOutcome{Decision: HookDecisionContinue}
	if len(matching) == 0 {
		return HookDispatchResult{OK: true, Outcome: finalOutcome}
	}

	var executed, suppressed, rejected []string
	var handles []*AsyncHookHandle
	var cur *GateVerdict
	if opts.BaseVerdict != nil {
		cp := *opts.BaseVerdict
		cur = &cp
	}

	fail := func(msg string) HookDispatchResult {
		return HookDispatchResult{
			OK: false, Outcome: finalOutcome, Executed: executed,
			Suppressed: suppressed, Rejected: rejected, AsyncHandles: handles, Error: msg,
		}
	}

	for _, h := range matching {
		lbl := h.ID
		if lbl == "" {
			lbl = h.App + ":" + h.Action
		}
		var bOpts map[string]any
		if opts.BindingOptions != nil {
			bOpts = opts.BindingOptions[h.App]
		}
		mergedOpts := mergeHookOptions(event.Options, bOpts, h.Options)
		if event.ReadOnly && (h.Mode == "async" || isHookMutating(mergedOpts, HookAction{})) {
			suppressed = append(suppressed, lbl)
			continue
		}
		if opts.ActionResolver == nil {
			return fail(fmt.Sprintf("hook %s missing action_resolver", lbl))
		}
		act, err := opts.ActionResolver(h.App, h.Action)
		if err != nil || act.Fn == nil {
			if h.Mode == "async" {
				suppressed = append(suppressed, lbl)
				continue
			}
			if err == nil {
				err = errors.New("nil action function")
			}
			return fail(fmt.Sprintf("hook %s resolve failed: %v", lbl, err))
		}
		if event.ReadOnly && isHookMutating(mergedOpts, act) {
			suppressed = append(suppressed, lbl)
			continue
		}
		ev := event
		ev.Options = mergedOpts
		if cur != nil {
			ev.Verdict = cur
		}
		timeout := resolveHookTimeout(h, opts.TimeoutOverride)
		if h.Mode == "async" {
			handles = append(handles, spawnAsyncHook(ctx, lbl, act, ev, timeout))
			executed = append(executed, lbl)
			continue
		}
		out, err := runSyncHook(ctx, lbl, act, ev, timeout)
		if err != nil {
			return fail(err.Error())
		}
		executed = append(executed, lbl)
		if out.Decision == HookDecisionTighten && out.Verdict != nil {
			if cur == nil {
				if (out.Verdict.ExitCode == 0 && out.Verdict.Status == "OK") || out.Verdict.AllowAdmin {
					rejected = append(rejected, lbl)
					return fail(fmt.Sprintf("hook %s lattice violation: tighten cannot emit 0|OK", lbl))
				}
				tv := *out.Verdict
				safe := make(map[string]any, len(tv.Details))
				for k, v := range tv.Details {
					if !hookProtectedKeys[k] {
						safe[k] = v
					}
				}
				tv.Details = safe
				reason := out.Reason
				if reason == "" {
					reason = tv.Reason
				}
				return HookDispatchResult{
					OK: true, Outcome: HookOutcome{Decision: HookDecisionTighten, Verdict: &tv, Reason: reason},
					Executed: executed, Suppressed: suppressed, Rejected: rejected, AsyncHandles: handles,
				}
			}
			next, err := EnforceMonotonicVerdict(*cur, *out.Verdict)
			if err != nil {
				rejected = append(rejected, lbl)
				continue
			}
			cur = &next
			reason := out.Reason
			if reason == "" {
				reason = next.Reason
			}
			finalOutcome = HookOutcome{Decision: HookDecisionTighten, Verdict: cur, Reason: reason}
		}
	}
	return HookDispatchResult{
		OK: true, Outcome: finalOutcome, Executed: executed,
		Suppressed: suppressed, Rejected: rejected, AsyncHandles: handles,
	}
}
