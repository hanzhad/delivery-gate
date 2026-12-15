# PR Gate & Workspace Delivery Plugin (`delivery-gate`)

This Antigravity plugin enforces isolated workspace delivery, two-layer guards, and merge gates through `core/` and `adapters/`.

## Components

- `hooks/guard.py`: Enforces `PreToolUse` and `Stop` checks through `core/guard_engine.py`.
  - **Layer A (always active):** Protects host secrets, `~/.gemini/config/**`, and tracked files in `.devcontainer/agent-devcontainer/` repositories. Denies direct `ssh` or `docker exec` targeting `devcontainer-orchestrator`. Binds MCP session identity and restricts `swarm` to `workspace: "inherit"`.
  - **Layer B (opt-in via `.delivery-gate/config.json`):** Enforces coordinator barriers, `gh pr merge` bans, `gate_merge` receipt checks, and repository perimeter rules.
  - **`Stop` hook:** Queries `devcontainer-orchestrator` for open session slots and returns `decision: "continue"` up to three times per head SHA.
- `mcp/ro_mcp.py` (`delivery-gate-ro`): Exposes two read-only gate tools: `pr_gate_status` and `gate_config_get`.
- `mcp/rw_mcp.py` (`delivery-gate-rw`): Exposes three write gate tools: `gate_merge` (with `confirm_owner` and post-merge local checkout sync), `gate_config_set`, and `gate_override_set`.
- `skills/slot-delivery/SKILL.md`: Guides single-task, DAG, and `/teamwork` delivery through `scripts/deliver.py` and `agent-mcp`.
- `skills/project-onboarding/SKILL.md`: Guides `agent-devcontainers` or `local-worktree` onboarding, RAM credentials, `.delivery-gate/config.json`, and linter setup.
- `rules/AGENTS.md`: Defines workspace, MCP surface, two-layer guard, coordinator, and diff-budget boundaries.

## Workspace Tools

**Warning:** Never pass or log `lease_token` values.

Use `agent-mcp` for slot lifecycle (`acquire`, `resume`, `park`, `release`) and slot operations (`slot_*`). Use `delivery-gate-ro` and `delivery-gate-rw` only for merge gate and configuration operations.

## Installation

1. Upgrade `handbook` to zero hooks and zero MCP servers, and remove legacy `pr-gate` plugin files first.
2. Run the installer to copy the plugin bundle, `core/`, and `adapters/` into `~/.gemini/config/plugins/delivery-gate/`:
   ```sh
   python3 scripts/install-antigravity.py
   ```
3. Verify zero drift after installation:
   ```sh
   python3 scripts/install-antigravity.py --check
   ```
