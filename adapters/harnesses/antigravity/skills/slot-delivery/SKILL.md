---
name: slot-delivery
description: >-
  Deliver code, tests, commits, and pull requests inside isolated workspaces
  (`dev-slots` or `local-worktree`) and merge through `pr-gate`. Use whenever
  a task modifies tracked files, runs tests, opens a pull request, or merges
  changes in any repository.
---

# Isolated Slot Delivery (`deliver.py` + `/teamwork` + `pr-gate`)

All tracked file edits, test runs, commits, pushes, and pull requests execute inside an isolated workspace (`dev-slots` or `local-worktree`).

## 1. Check `.delivery-gate/config.json` First

Inspect `<project_root>/.delivery-gate/config.json` with `gate_config_get` before leasing a workspace or dispatching workers. Use `slot_read` with `slot="@main"` for slotless read-only inspection.

- **Missing config:** Stop immediately and ask the owner to onboard the repository (`project-onboarding` skill).
- **Direct edits:** Never modify `.delivery-gate/config.json` with file-write tools; use `gate_config_set` or `pr-gate config set`.

## 2. Single Task, DAG `tasks[]`, and `resume` via `deliver.py`

Run `run_workflow` with `<plugin_dir>/skills/slot-delivery/scripts/deliver.py` (`type_name="self"`, `model="inherit"`). Pass only a boundary contract (`problem`, `boundaries`, `acceptance_criteria`).

- **Single task:** Pass `project_root` (or `repo`), `branch`, `holder`, `problem`, `boundaries`, `acceptance_criteria`, and `test_command`.
- **DAG plan:** Pass `tasks` (list of `TaskNode` dicts with `depends_on`), `base_branch`, `staging_merge`, and `max_parallel`.
  - Keep `max_parallel: 1` when targeting the default branch.
  - Set `max_parallel > 1` only when `staging_merge: true` targets a registered staging branch (`feat/<slug>`).
- **Resume existing work:** Pass `workspace_id` (or `slot`) and/or `pr_number`. `DeliveryEngine` validates existing `[test-writer] ` commits and enforces `implementer_session != test_writer_session`.
- **`SLICE_TOO_LARGE` triage:** `DeliveryEngine` never runs `git reset --hard`. It captures `slot_diff` and invokes a read-only `Slice Triage Auditor` (`SPLIT_TASK`, `REWRITE_TASK`, or `REQUEST_OVERRIDE` with `workspace.park()`).

## 3. `/teamwork` Staging Flow in `feat/<slug>`

Use `/teamwork` for multi-slice features targeting an integration branch `feat/<slug>`:

1. Register plan tickets idempotently via `TrackerPort.ensure_plan_tickets` (`sub_issues` for `4+` slices, `checklist` for `2-3` slices).
2. Initialize the staging ledger with `pr-gate staging init feat/<slug> --repo <owner>/<repo>`.
3. Dispatch slice workers on `swarm` with `workspace: "inherit"` only (`share` and `branch` are blocked).
4. Merge child PRs (`fix/*` or `feat/*` -> `feat/<slug>`) via `pr-gate <PR> --repo <owner>/<repo> --staging-base feat/<slug> --merge`.
5. Open one final Rollup PR (`feat/<slug> -> <default_branch>`) with `<!-- EXECUTORS:START --> ... <!-- EXECUTORS:END -->` and merge via `pr-gate --merge`.

## 4. External Team Repositories Without `auto-review`

When `gates.reviewers` has no `auto-review` entry on a third-party repository:

1. Run a quiet local self-review over `slot_diff` before opening the pull request.
2. Check diff scope, error paths, test coverage, and zero dead production helpers.
3. Include `<!-- EXECUTORS:START --> ... <!-- EXECUTORS:END -->` in the pull request body.

## 5. `pr-gate` Exit Outcomes

- `0|OK`: Ready to merge via `pr-gate <PR> --repo <owner>/<repo> --merge`.
- `2|WAIT_*`: CI or reviewers are still running; continue `pr-gate --watch`.
- `3|FIX_*`: CI failure, conflict, or review finding; fix in the workspace and push.
- `4|NEEDS_META`: Missing required CI or `Lint` check; park the workspace and report to the owner.
- `5|NEEDS_OWNER`: Protected path, `CODEOWNERS`, or human approval gate; release if receipt permits and report to the owner.
- `5|PR_TOO_LARGE` / `5|CIRCUIT_BREAKER` / `7|BLOCKED_INFRA`: Park the workspace and surface the exact reason to the owner.
