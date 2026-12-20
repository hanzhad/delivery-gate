# delivery-gate

Install `delivery-gate` with one command, then verify the host setup with `delivery-gate doctor --json`.

```powershell
irm https://github.com/hanzhad/delivery-gate/releases/latest/download/install.ps1 | iex
```

```sh
curl -fsSL https://github.com/hanzhad/delivery-gate/releases/latest/download/install.sh | sh
```

```sh
delivery-gate doctor --json
```

`delivery-gate` is a merge-gate, guard, and skill-policy engine for isolated workspaces and host-global agent environments.

## Mental Model

Four orthogonal concepts define every installed package and policy:

| Concept | Values | Purpose |
|---|---|---|
| `source` | `official`, `<source>`, `local` | Defines where an app or preset installs from. |
| `scope` | `project`, `global` | Defines where an app activates (`.delivery-gate/config.json` or `$DELIVERY_GATE_HOME/config.json`). |
| `provides` | `workspace`, `forge`, `tracker`, `reviewer`, `hooks`, `guard`, `harness`, `skill` | Defines the roles an app provides (`skill` is strictly zero-code). |
| `preset` | `<provider>/<name>` | Composes apps, role defaults, and optional `AGENTS.md` guidance across repositories or globally. |

## Global vs Project Activation

- **Project config (`.delivery-gate/config.json`):** Activates project-scoped apps and presets for one repository.
- **Global config (`$DELIVERY_GATE_HOME/config.json`):** Activates global-scoped `guard` and `skill` apps and global presets across the host.
- **Non-weakening guards:** Global guards run in Layer A (outside repos) and Layer B (inside repos); repository configs cannot disable or weaken them.
- **Declarative `exec_only` rules:** `guard.ask_rules` entries with `"exec_only": true` match only unwrapped command segments of `exec_tools`, never file content.

## Architecture

- `internal/core/` holds stdlib-only domain logic (`config`, `gate_engine`, `guard_engine`, `mcp_engine`, `diff_policy`, `hook_engine`, `state_store`).
- `internal/runtime/` holds host execution (`trust`, `marketplace`, `app_host`, `cli_env`, `local_sync`, `cli`).
- External apps run as isolated JSON-over-stdio (`api_version: 1`) subprocesses.

## Trust Model

1. **Tier 1 (Official Anchor):** `internal/runtime/trust.go` pins `OFFICIAL_INDEX_URL` and verifies every app and preset by `sha256` against `$DELIVERY_GATE_HOME/apps.lock.json`.
2. **Tier 2 (Owner Sources):** `$DELIVERY_GATE_HOME/sources.json` stores owner-approved private indexes managed with `setup --source` and `app source` commands.
3. **Tier 3 (Untrusted Repo Config):** `.delivery-gate/config.json` rejects URLs, home paths, forbidden keys, and unknown apps before execution.
4. **Local Snapshots:** `app register` copies validated local app files into `$DELIVERY_GATE_HOME/apps/<name>/` as read-only snapshots with `sha256` lock entries.

## App and Preset Sources

`delivery-gate` supports three sources for external apps and presets.
Repositories reference every installed app identically by identifier in `.delivery-gate/config.json`, regardless of source.

### 1. Public Catalog (`official`)

`official` points to the default `hanzhad/delivery-gate-apps` catalog.
Choose `official` for standard adapters, reviewers, harnesses, and presets.

- Search apps: `delivery-gate app search [query]`
- Inspect app details: `delivery-gate app info <name>`
- Install an app: `delivery-gate app install <name>`
- Update remote apps: `delivery-gate app update [name]`
- Remove a remote app: `delivery-gate app remove <name>`
- Update installed presets independently: `delivery-gate preset update [ref]`

### 2. Private Repository (`sources.json`)

Private sources use an owner-approved Git repository or HTTPS index in `$DELIVERY_GATE_HOME/sources.json`.
Choose a private repository for team or organization adapters and presets shared across developers.

- Register a private source: `delivery-gate app source add <url> --name <name>`
- List private sources: `delivery-gate app source list`
- Install an app from a private source: `delivery-gate app install <name> --source <name>`
- Update presets from a private source: `delivery-gate preset update [ref] --source <name>`
- Remove a private source: `delivery-gate app source remove <name>`

### 3. Local Disk Registration (`local`)

Local registration installs personal hooks and host adapters from disk without a Git repository.
Choose `local` for personal hooks, experiments, or host-only adapters.

**Warning:** Registering, updating, and removing a local app require explicit owner confirmation (`--confirm-owner`).

- Register a local app from disk: `delivery-gate app register ~/my-hooks/custom-hook --confirm-owner`
- Update a local app after source edits: `delivery-gate app register ~/my-hooks/custom-hook --confirm-owner`
- Remove a local app: `delivery-gate app remove <name> --confirm-owner`
- List installed apps and source indicators: `delivery-gate app list`
- Import a local preset file: `delivery-gate preset import <file> --name <name>`

`delivery-gate app list` prints `[official]`, `[<source>]`, or `[local]` in text mode and `source_type` in `--json` mode.

## Snapshots, Updates, and Tamper Protection

`delivery-gate app register` copies validated files into `$DELIVERY_GATE_HOME/apps/<name>/` and skips `.git` and `__pycache__`.
Registered local apps continue working across `git` branch switches and working-tree cleans.

- **Source folder edits:** Editing files in the original source folder does not change execution until you re-register the app.
- **Re-registration:** Run `delivery-gate app register <path> --confirm-owner` to snapshot updated source files into `$DELIVERY_GATE_HOME/apps/<name>/`.
- **Remote app updates:** `delivery-gate app update` skips local apps and updates only `official` and private-source apps.
- **Independent preset updates:** `delivery-gate preset update` refreshes `official` and `sources.json` presets without reinstalling running apps.
- **Local preset updates:** `delivery-gate preset update` rejects `local/<name>` presets; run `delivery-gate preset import <file> --name <name>` instead.

**Warning:** Modifying registered files inside `$DELIVERY_GATE_HOME/apps/<name>/` without re-registration blocks execution with `TAMPER_DETECTED`.
Re-register the app with `--confirm-owner` to accept valid changes and restore execution.

## CLI & MCP Usage

All commands support non-interactive `--json` output and emit structured errors (`INVALID_ARGS`, exit `2`).

- `delivery-gate setup [--source <url>] [--harness <name>|none] --json`
- `delivery-gate doctor [--project-root <dir>] --json`
- `delivery-gate upgrade [--check] --json`
- `delivery-gate init --workspace <name> --forge <name> --repo <owner/repo> --json`
- `delivery-gate app search|info|install|register|update|remove|list [--global|-g] --json`
- `delivery-gate app source add|list|remove --json`
- `delivery-gate config get|set [--global|-g] [--project-root <dir>] --json`
- `delivery-gate rules sync [--global|-g] [--project-root <dir>] --json`
- `delivery-gate preset list|import|export|update|remove --json`
- `delivery-gate mcp --mode ro|rw` (exposes `pr_gate_status`, `gate_config_get`, `gate_merge`, `gate_config_set`, `gate_override_set`)

## Verification

```sh
go vet ./...
go test -race ./...
python3 -m unittest discover -s tests -v
python3 -m compileall -q scripts tests
shellcheck bin/pr-gate bin/delivery-gate install.sh
python3 scripts/scan.py --tree .
python3 scripts/scan.py --history
./bin/delivery-gate diff-check
```
