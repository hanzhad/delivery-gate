---
name: project-onboarding
description: >-
  Onboard a repository onto `agent-devcontainers` or `local-worktree`, RAM-only
  forge credentials, `.delivery-gate/config.json`, `presets[]`, `hooks[]`, and
  CI lint checks. Use when a repository lacks `.delivery-gate/config.json` or
  fails `gate_config_get`.
---

# Project Onboarding

Follow these steps in order to onboard a repository onto `delivery-gate` (`delivery-gate-ro` / `delivery-gate-rw`).

## 1. Choose and Verify `workspace.kind`

1. Select `agent-devcontainers` for `devcontainer-orchestrator` container slots or `local-worktree` for local `git worktree` isolation.
2. For `agent-devcontainers`, verify orchestrator readiness with `devcontainer-orchestrator operator status --json` or `delivery-gate workspace status`.
3. Configure `workspace.options.transport` (`docker`, `local`, or `ssh`) and `engine_container` (default `devcontainer-orchestrator`).
4. For `local-worktree`, verify `git --version` and a clean default branch (`origin/<default_branch>`).

## 2. Unlock RAM-Only Credentials

**Warning:** Never ask for tokens in chat and never write secrets to tracked files.

1. Unlock GitHub credentials via RAM-only `auth-unlock` (or `gh auth status`) before running `delivery-gate`.
2. Set `LINEAR_API_KEY` in the runtime environment only when configuring a `linear` tracker.

## 3. Discover Extensions and Write `.delivery-gate/config.json`

Adding `.delivery-gate/config.json` enables Layer B guard enforcement on top of always-on Layer A host protections.

1. Run `delivery-gate app list` (or `pr-gate app list`) to inspect installed apps, `self-review` actions, and preset providers.
2. Confirm `version: 2`, `presets[]`, workspace kind, default branch, reviewer policy, and `hooks[]` with the owner.
3. Write `<project_root>/.delivery-gate/config.json` atomically via `gate_config_set` (`delivery-gate-rw`) or `delivery-gate config set --project-root <dir> --stdin-json`.
4. Verify the resolved config with `gate_config_get` (`delivery-gate-ro`) or `delivery-gate config get --resolved`.
5. Verify diff budget defaults with `delivery-gate diff-check`.

## 4. Configure Linter and Canary Test (Owned Code Repositories)

Before enabling `"linter_required": true` in `gates`:

1. Add a native linter rule enforcing the architectural boundary `prod -/-> test` (production code must not import test modules).
2. Add a 10-15 line negative canary test verifying that the boundary check catches violations.
3. Add a CI step named `Lint` (or configure `gates.lint_check`) so `delivery-gate` detects step-level lint success.

## 5. Enable Optional Reviewers and Merge Policy

Ask the owner before enabling `auto-review`, `check-run`, or `human-approval` in `gates.reviewers`, or setting `gates.merge_policy`.
