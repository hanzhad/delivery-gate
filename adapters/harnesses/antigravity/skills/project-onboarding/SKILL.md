---
name: project-onboarding
description: >-
  Onboard a repository onto `dev-slots` or `local-worktree`, RAM-only forge
  credentials, `.delivery-gate/config.json`, and CI lint checks. Use when a
  repository lacks `.delivery-gate/config.json` or fails `gate_config_get`.
---

# Project Onboarding

Follow these steps in order to onboard a repository onto `delivery-gate`.

## 1. Choose and Verify `workspace.kind`

1. Select `dev-slots` for container-isolated Docker slots or `local-worktree` for local `git worktree` isolation without Docker or SSH.
2. For `dev-slots`, verify slot readiness with `dev-container doctor --live`.
3. For `local-worktree`, verify `git --version` and a clean default branch (`origin/<default_branch>`).

## 2. Unlock RAM-Only Credentials

Never ask for tokens in chat and never write secrets to tracked files.

1. Unlock GitHub credentials via RAM-only `auth-unlock` (or `gh auth status`) before running `pr-gate`.
2. Set `LINEAR_API_KEY` in the runtime environment only when configuring a `linear` tracker.

## 3. Write `.delivery-gate/config.json`

1. Confirm workspace kind, default branch, reviewer policy, and gate flags with the owner.
2. Write `<project_root>/.delivery-gate/config.json` atomically via `gate_config_set` MCP or `pr-gate config set --project-root <dir> --stdin-json`.
3. Verify the written config with `gate_config_get`.

## 4. Configure Linter and Canary Test (Owned Code Repositories)

Before enabling `"linter_required": true` in `gates`:

1. Add a native linter rule enforcing the architectural boundary `prod -/-> test` (production code must not import test modules).
2. Add a 10–15 line negative canary test verifying that the boundary check catches violations.
3. Add a CI step named `Lint` (or configure `gates.lint_check`) so `pr-gate` detects step-level lint success.

## 5. Enable Optional Reviewers

Ask the owner before enabling `auto-review`, `check-run`, or `human-approval` in `gates.reviewers`.
