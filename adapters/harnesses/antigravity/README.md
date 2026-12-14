# PR Gate & Workspace Delivery Plugin (`delivery-gate`)

This Antigravity plugin enforces isolated workspace delivery, perimeter guards, and merge gates through `core/` and `adapters/`.

## Components

- `hooks/guard.py`: Enforces `PreToolUse` and `Stop` checks using `core/guard_engine.py`.
- `mcp/ro_mcp.py`: Exposes read-only tools (`slot_read`, `slot_grep`, `slot_glob`, `slot_diff`, `slot_status`, `pr_gate_status`, `gate_config_get`).
- `mcp/rw_mcp.py`: Exposes read-write tools (`slot_write`, `slot_edit`, `gate_config_set`, `gate_override_set`) without `lease_token` parameters.
- `skills/slot-delivery/SKILL.md`: Guides single-task, DAG, and `/teamwork` delivery via `scripts/deliver.py`.
- `skills/project-onboarding/SKILL.md`: Guides workspace onboarding, RAM credentials, `.delivery-gate/config.json`, and linter setup.
- `rules/AGENTS.md`: Defines workspace, `@main`, coordinator, and diff-budget boundaries.

## Installation

1. Upgrade `handbook` to `0` hooks and `0` MCP servers and remove legacy `pr-gate` plugin files first.
2. Run the installer to copy the plugin bundle, `core/`, and `adapters/` into `~/.gemini/config/plugins/delivery-gate/`:
   ```sh
   python3 scripts/install-antigravity.py
   ```
3. Verify zero drift after installation:
   ```sh
   python3 scripts/install-antigravity.py --check
   ```
