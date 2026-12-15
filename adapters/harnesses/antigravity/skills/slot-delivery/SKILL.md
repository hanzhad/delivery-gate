---
name: slot-delivery
description: >-
  Deliver code, tests, commits, and pull requests inside isolated workspaces
  (`agent-devcontainers` or `local-worktree`) and merge through `delivery-gate`.
  Use whenever a task modifies tracked files, runs tests, opens a pull request,
  or merges changes in any repository.
---

# Isolated Slot Delivery (`deliver.py` + `/teamwork` + `delivery-gate`)

Execute all tracked file edits, test runs, commits, pushes, and pull requests inside an isolated workspace (`agent-devcontainers` or `local-worktree`).

## 1. Check `.delivery-gate/config.json` First

Inspect `<project_root>/.delivery-gate/config.json` with `gate_config_get` (`delivery-gate-ro`) before leasing a workspace or dispatching workers. Use `agent-mcp` `slot_read` with `slot="@main"` for slotless read-only inspection.

- **Two-layer guard:** `hooks/guard.py` always runs Layer A (secrets, tracked `.devcontainer/agent-devcontainer/` host files, `devcontainer-orchestrator` `ssh`/`docker exec` bans, MCP session binding). Presence of `.delivery-gate/config.json` enables Layer B (coordinator barrier, `gh pr merge` ban, `gate_merge` checks, repository perimeter).
- **Missing config:** Stop immediately and ask the owner to onboard the repository (`project-onboarding` skill).
- **Direct edits:** Never modify `.delivery-gate/config.json` with file-write tools; use `gate_config_set` (`delivery-gate-rw`) or `delivery-gate config set`.
- **CLI inspection:** Run `delivery-gate config get --resolved` for merged `presets[]`, `delivery-gate app list` for extensions, and `delivery-gate diff-check` for diff budgets.

## 2. Single Task, DAG `tasks[]`, and `resume` via `deliver.py`

Run `run_workflow` with `<plugin_dir>/skills/slot-delivery/scripts/deliver.py` (`type_name="self"`, `model="inherit"`). Pass only a boundary contract (`problem`, `boundaries`, `acceptance_criteria`).

- **Single task:** Pass `project_root` (or `repo`), `branch`, `holder`, `problem`, `boundaries`, `acceptance_criteria`, and `test_command`.
- **DAG plan:** Pass `tasks` (list of `TaskNode` dicts with `depends_on`), `base_branch`, `staging_merge`, and `max_parallel`.
  - Keep `max_parallel: 1` when targeting the default branch.
  - Set `max_parallel > 1` only when `staging_merge: true` targets a registered staging branch (`feat/<slug>`).
- **Resume existing work:** Pass `workspace_id` (or `slot`) and/or `pr_number`. `DeliveryEngine` validates existing `[test-writer] ` commits and enforces `implementer_session != test_writer_session`.
- **`SLICE_TOO_LARGE` triage:** `DeliveryEngine` never runs `git reset --hard`. It captures `slot_diff` and invokes a read-only `Slice Triage Auditor` (`SPLIT_TASK`, `REWRITE_TASK`, or `REQUEST_OVERRIDE` with `workspace.park()`).
- **Post-merge local sync:** After merging, `deliver.py` fast-forwards clean local default-branch checkouts and surfaces any `sync_warning` without failing the merge.

## 3. Stage `hooks[]` and Built-In `self-review`

Configure typed `hooks[]` (`version: 2`) using installed app actions across the 9 canonical stages: `acquire`, `test_writer`, `implement`, `open_pr`, `fix`, `triage`, `release`, `gate_evaluate`, and `merge`.

- **Execution modes:** `sync` hooks block transitions and park the workspace on failure or timeout. `async` hooks run with bounded timeouts and deterministic cleanup.
- **Read-only & watch purity:** Single `delivery-gate <PR>` (`pr_gate_status`) calls suppress `async` and mutating hooks. Watch ticks suppress `gate_evaluate` hooks until a settled non-drift verdict.
- **Built-in `self-review`:** Configure `{"stage": "open_pr", "when": "before", "mode": "sync", "app": "self-review", "action": "run", "options": {"require_clean": true}}` to inspect `slot_diff` for debug leftovers, empty assertions, or excessive file churn (`max_files`).

## 4. `/teamwork` Staging Flow in `feat/<slug>`

Use `/teamwork` for multi-slice features targeting an integration branch `feat/<slug>`:

1. Register plan tickets idempotently via `TrackerPort.ensure_plan_tickets` (`sub_issues` for `4+` slices, `checklist` for `2-3` slices).
2. Initialize the staging ledger with `delivery-gate staging init feat/<slug> --repo <owner>/<repo>`.
3. Dispatch slice workers on `swarm` with `workspace: "inherit"` only (`share` and `branch` are blocked).
4. Merge child PRs (`fix/*` or `feat/*` -> `feat/<slug>`) via `gate_merge` or `delivery-gate <PR> --repo <owner>/<repo> --staging-base feat/<slug> --merge`.
5. Open one final Rollup PR (`feat/<slug> -> <default_branch>`) with `<!-- EXECUTORS:START --> ... <!-- EXECUTORS:END -->` and merge via `gate_merge` or `delivery-gate --merge`.

## 5. External Team Repositories Without `auto-review`

When `gates.reviewers` has no `auto-review` entry on a third-party repository:

1. Enable `self-review` (`app: "self-review"`, `action: "run"`) or review `slot_diff` locally before opening the pull request.
2. Check diff scope, error paths, test coverage, and zero dead production helpers.
3. Include `<!-- EXECUTORS:START --> ... <!-- EXECUTORS:END -->` in the pull request body.

## 6. Pure Gate MCP Surface, `confirm_owner`, Local Sync, and `Stop` Hook

- **5-tool MCP surface:** Use `delivery-gate-ro` (`pr_gate_status`, `gate_config_get`) and `delivery-gate-rw` (`gate_merge`, `gate_config_set`, `gate_override_set`). Use `agent-mcp` for `acquire`, `resume`, `park`, `release`, and `slot_*` operations.
- **Owner confirmation:** On `NEEDS_OWNER`, ask the owner first. Then call `gate_merge` with `confirm_owner: true` from the coordinator session. The guard triggers `force_ask` and scopes the one-time override to `(repo, pr, head_sha, session)`.
- **Post-merge local sync:** `gate_merge` runs `git pull --ff-only` on clean default-branch host checkouts and reports any `sync_warning` without failing the merge.
- **`Stop` hook:** Park or release active `agent-devcontainers` slots before stopping. Otherwise `hooks/guard.py` returns `decision: "continue"` up to three times per head SHA.

## 7. `delivery-gate` / `pr-gate` Exit Outcomes

- `0|OK`: Ready to merge via `gate_merge` or `delivery-gate <PR> --repo <owner>/<repo> --merge`.
- `2|WAIT_*`: CI or reviewers are still running; continue `delivery-gate --watch`.
- `3|FIX_*`: CI failure, conflict, or review finding; fix in the workspace and push.
- `4|NEEDS_META`: Missing required CI or `Lint` check; park the workspace and report to the owner.
- `5|NEEDS_OWNER`: Protected path or human approval gate; confirm with the owner before `gate_merge` (`confirm_owner: true`), or release.
- `5|PR_TOO_LARGE` / `5|CIRCUIT_BREAKER` / `7|BLOCKED_INFRA`: Park the workspace and surface the exact reason to the owner.
- `6|HEAD_DRIFTED`: Pull request head SHA changed since evaluation; re-evaluate before merging.
