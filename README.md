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

`delivery-gate` is a pure merge-gate and isolated-workspace delivery engine.

## Architecture

- `core/` holds stdlib-only domain logic (`config`, `reviewers`, `gate_engine`, `delivery_engine`, `guard_engine`, `mcp_engine`, `diff_policy`, `hook_engine`, `state_store`).
- `runtime/` holds host execution (`trust`, `marketplace`, `app_host`, `cli_env`, `local_sync`, `cli`).
- External apps run as isolated JSON-over-stdio (`api_version: 1`) subprocesses from `hanzhad/delivery-gate-apps`.

## 3-Tier Fail-Closed Trust Model

1. **Tier 1 (Official Anchor):** `runtime/trust.py` compiles in `OFFICIAL_INDEX_URL` and verifies every app and preset by `sha256` against `$DELIVERY_GATE_HOME/apps.lock.json`.
2. **Tier 2 (Owner Sources):** `$DELIVERY_GATE_HOME/sources.json` stores owner-approved private indexes managed by CLI commands (`setup --source`, `app source add|remove`).
3. **Tier 3 (Untrusted Repo Config):** `.delivery-gate/config.json` rejects URLs, home paths, forbidden keys, and unknown apps before execution.

## CLI & MCP Usage

All commands support non-interactive `--json` output and emit structured errors (`INVALID_ARGS`, exit `2`).

- `delivery-gate setup [--source <url>] [--harness antigravity|none] --json`
- `delivery-gate doctor [--project-root <dir>] --json`
- `delivery-gate upgrade [--check] --json`
- `delivery-gate init --repo <owner/repo> --json`
- `delivery-gate app search|info|install|update|remove|list --json`
- `delivery-gate preset list|import|export --json`
- `delivery-gate deliver --json` (reads task JSON from `stdin` and exchanges `subagent.run` NDJSON frames)
- `delivery-gate mcp --mode ro|rw` (exposes `pr_gate_status`, `gate_config_get`, `gate_merge`, `gate_config_set`, `gate_override_set`)

## Verification

```sh
python3 -m unittest discover -s tests -v
python3 -m unittest tests/test_core_purity.py -v
python3 -m compileall -q core runtime scripts tests
shellcheck bin/pr-gate bin/delivery-gate install.sh
python3 scripts/scan.py --tree .
python3 scripts/scan.py --history
./bin/delivery-gate diff-check
```
