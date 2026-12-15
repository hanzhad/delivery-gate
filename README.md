# delivery-gate

Ports-and-adapters pull request merge gate and isolated workspace delivery engine.

## Architecture

- `core/`: Stdlib-only domain models, runtime-checkable ports, gate engine, hook engine, diff policy, state store, delivery engine, guard engine, and pure gate MCP server.
- `adapters/`: Thin adapters for GitHub (`forges/`), `agent-devcontainers` and `local-worktree` (`workspaces/`), reviewers, trackers, and built-in apps. Also includes `local_sync.py` and the Antigravity plugin (`harnesses/antigravity/`).
- External extensions: Load repo-specific presets and hook apps from external bundles without adding repo-specific policy to `core/`.

## Pure Gate MCP Surface

`delivery-gate` exposes five pure gate tools over stdio JSON-RPC 2.0:

- `delivery-gate-ro` (`mcp/ro_mcp.py`): `pr_gate_status`, `gate_config_get`.
- `delivery-gate-rw` (`mcp/rw_mcp.py`): `gate_merge`, `gate_config_set`, `gate_override_set`.

Use `agent-mcp` for container slot lifecycle (`acquire`, `resume`, `park`, `release`) and slot file or command operations (`slot_*`).

- **`confirm_owner` on `gate_merge`:** Coordinators can clear `NEEDS_OWNER` after owner confirmation by passing `confirm_owner: true`. The engine binds a one-time override to `(repo, pr, head_sha, session)` under `merge_lock` and deletes it on exit.
- **Post-merge local checkout sync:** `gate_merge` and `deliver.py` fast-forward clean local default-branch checkouts (`git pull --ff-only`) after a successful merge. Sync skips or failures return `sync_warning` without failing the merge.

## Two-Layer Antigravity Guard & `Stop` Hook

`adapters/harnesses/antigravity/hooks/guard.py` enforces `PreToolUse` and `Stop` checks:

- **Layer A (always active):** Protects host secrets, `~/.gemini/config/**`, and tracked files in `.devcontainer/agent-devcontainer/` repositories. Denies direct `ssh` or `docker exec` targeting `devcontainer-orchestrator`. Binds MCP session identity on lifecycle and gate tools, and enforces `swarm` `workspace: "inherit"`.
- **Layer B (opt-in via `.delivery-gate/config.json`):** Activates coordinator edit barriers, `gh pr merge` bans on `run_command` and `slot_exec`, and repository perimeter rules. Enforces `gate_merge` receipt and `merge_policy` checks.
- **`Stop` hook (`continue`):** Checks `devcontainer-orchestrator operator status --json` for active session slots. Returns `decision: "continue"` up to three times per head SHA until you park or release the slot.

### GitHub `forge.gh_guard` Options

Configure `forge.gh_guard` in `.delivery-gate/config.json` (or presets) to customize `GitHubForge` CLI guard verdicts. Valid verdicts are `"allow"`, `"ask"`, and `"deny"`:

| Key | Default | Scope |
| --- | --- | --- |
| `pr_create_slot` | `"allow"` | `gh pr create` inside `slot_exec` |
| `pr_create` | `"ask"` | `gh pr create` on host commands |
| `pr_close` | `"ask"` | `gh pr close` |
| `pr_reopen` | `"ask"` | `gh pr reopen` |
| `pr_review` | `"ask"` | `gh pr review` |
| `pr_merge_admin` | `"deny"` | `gh pr merge --admin` |

The guard always denies `gh repo delete`, `--add-label ... no-review`, `gh pr merge --auto`, and non-admin merges without `--match-head-commit`. It also denies GraphQL and REST merge, review, and status mutations.

### `agent-devcontainers` Transports

`AgentDevcontainersWorkspace` supports `local`, `docker`, `wsl`, and `ssh` transports via `workspace.transport` or `AGENT_DEVCONTAINERS_TRANSPORT`.

- `wsl`: Runs `wsl.exe -e docker exec -i <engine_container> devcontainer-orchestrator ...` and maps `projects_root` to `/projects`. You can also select this mode with `ssh_target: "wsl"`.
- Windows fallback: When `transport` is `docker` on Windows without Docker Desktop, `AgentDevcontainersWorkspace` retries via `wsl.exe` when `wsl.exe` is available. `AutoReviewReviewer` also falls back to `wsl.exe` on Windows when `auto-review` is absent on `PATH`.

## CLI Commands

- Evaluate a pull request: `delivery-gate <PR> --repo <owner>/<repo>`
- Merge a pull request: `delivery-gate <PR> --repo <owner>/<repo> --merge`
- Check diff size budgets: `delivery-gate diff-check --range origin/main..HEAD`
- Inspect resolved config: `delivery-gate config get --resolved`
- List installed apps and actions: `delivery-gate app list`
- Manage workspaces: `delivery-gate workspace status`

## Antigravity Plugin Installation

1. Upgrade `handbook` to zero hooks and zero MCP servers, and remove legacy `pr-gate` plugin files first.
2. Install the plugin bundle into `~/.gemini/config/plugins/delivery-gate/`:
   ```sh
   python3 scripts/install-antigravity.py
   ```
3. Verify zero drift:
   ```sh
   python3 scripts/install-antigravity.py --check
   ```

## Verification

Run these checks inside a leased workspace:

```sh
python3 -m unittest discover -s tests -v
python3 -m unittest tests/test_core_purity.py -v
python3 -m compileall -q core adapters scripts tests
shellcheck bin/pr-gate bin/delivery-gate
python3 scripts/scan.py --tree .
python3 scripts/scan.py --history
./bin/delivery-gate diff-check
```
