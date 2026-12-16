# hanzhad/delivery-gate

Merge gate for pull requests and delivery engine for isolated workspaces.

## Architecture Boundaries

Keep the repository separated into two layers plus external stdio apps:

- `core/`: Pure stdlib domain logic (`models.py`, `ports.py`, `config.py`, `reviewers.py`, `gate_engine.py`, `hook_engine.py`, `mcp_engine.py`, `state_store.py`, `delivery_engine.py`, `diff_policy.py`, `guard_engine.py`).
  - Never import `runtime`, `tests`, `subprocess`, `shutil`, `urllib`, `socket`, `gh`, `ssh`, or vendor tokens into `core/`.
  - Verify boundaries with `tests/test_core_purity.py`.
- `runtime/`: Stdlib host layer (`trust.py`, `marketplace.py`, `app_host.py`, `cli_env.py`, `local_sync.py`, `cli.py`).
  - Execute external workspace, forge, tracker, reviewer, hook, and harness apps as `api_version: 1` JSON-over-stdio subprocesses.
  - Verify every installed app and preset by `sha256` against `$DELIVERY_GATE_HOME/apps.lock.json`.
  - Expose five pure gate MCP tools (`delivery-gate-ro`: `pr_gate_status`, `gate_config_get`; `delivery-gate-rw`: `gate_merge`, `gate_config_set`, `gate_override_set`).
- External apps & presets (`hanzhad/delivery-gate-apps` and owner `sources.json`):
  - Never ship built-in adapters or built-in presets in `hanzhad/delivery-gate`.

## Delivery & Safety Rules

- **Warning:** Never run `gh pr merge` (with or without `--admin`).
- Merge pull requests only via `gate_merge` (`delivery-gate-rw`, with `confirm_owner: true` after owner confirmation on `NEEDS_OWNER`) or `delivery-gate <PR> --merge`.
- **Warning:** Never log, print, or pass `lease_token` values.
- Edit files, run tests, commit, and push only inside a leased workspace slot or worktree.
- Park or release active slots before stopping.

## Verification

Run these commands inside the leased workspace before opening a pull request:

```bash
python3 -m unittest discover -s tests -v
python3 -m unittest tests/test_core_purity.py -v
python3 -m compileall -q core runtime scripts tests
shellcheck bin/pr-gate bin/delivery-gate install.sh
python3 scripts/scan.py --tree .
python3 scripts/scan.py --history
./bin/delivery-gate diff-check
```

## Commits & Prose

- Use Conventional Commits (`feat(...)`, `fix(...)`, `refactor(...)`, `docs(...)`, `chore(...)`).
- Write all documentation, comments, commit messages, and pull requests in ASD-STE100 English.
- State one idea per sentence, use active voice, and keep procedural steps `<= 20` words.
