# hanzhad/delivery-gate

Merge gate and policy engine for pull requests in isolated workspaces.

## Architecture Boundaries

Keep the repository separated into two layers plus external stdio apps:

- `core/`: Pure stdlib domain logic (`models.py`, `ports.py`, `config.py`, `gate_engine.py`, `hook_engine.py`, `mcp_engine.py`, `state_store.py`, `diff_policy.py`, `guard_engine.py`).
  - Never import `runtime`, `tests`, `subprocess`, `shutil`, `urllib`, `socket`, `gh`, `ssh`, or vendor tokens into `core/`.
  - Verify boundaries with `tests/test_core_purity.py`.
- `runtime/`: Stdlib host layer (`trust.py`, `marketplace.py`, `app_host.py`, `cli_env.py`, `local_sync.py`, `cli.py`).
  - Execute external workspace, forge, tracker, reviewer, hook, and harness apps as `api_version: 1` JSON-over-stdio subprocesses.
  - Verify every installed app and preset by `sha256` against `$DELIVERY_GATE_HOME/apps.lock.json`.
  - Expose five pure gate MCP tools (`delivery-gate-ro`: `pr_gate_status`, `gate_config_get`; `delivery-gate-rw`: `gate_merge`, `gate_config_set`, `gate_override_set`).
- External apps & presets (`hanzhad/delivery-gate-apps`, owner `sources.json`, and `local` disk snapshots):
  - Never ship built-in adapters or built-in presets in `hanzhad/delivery-gate`.

## App Isolation and Preset Composition

- **App isolation:** Each app owns only its own domain.
  - Never reference other apps, foreign kinds, or external domains inside an app.
- **Preset-only composition:** Combine workspace, forge, tracker, reviewer, and hook apps only through `presets[]` and `.delivery-gate/config.json`.
- **Preset inheritance:** Presets can inherit other presets through `presets[]` up to depth `3`.
  - Keep reusable base blocks in `delivery-gate-apps`.
  - Keep personal compositions in `delivery-gate-personal-presets`.
- **App-inheritance ban:** Never add `extends`, `dependencies`, or `requires_apps` in `app.json`.
  - Install and run each app standalone under `$DELIVERY_GATE_HOME/apps/<name>/` and `apps.lock.json`.

## App and Preset Sources

Choose one of three sources based on scope, then reference installed apps identically by identifier in `.delivery-gate/config.json`:

- **Public catalog (`official`):** `hanzhad/delivery-gate-apps` default catalog.
  - Choose `official` for standard adapters, reviewers, harnesses, and presets.
  - Run `delivery-gate app install <name>`, `delivery-gate app update [name]`, `delivery-gate app remove <name>`, and `delivery-gate preset update [ref]`.
- **Private repository (`sources.json`):** Owner-approved private Git repository or HTTPS index.
  - Choose `sources.json` for team or organization adapters and presets shared across developers.
  - Run `delivery-gate app source add <url> --name <name>`, `delivery-gate app install <name> --source <name>`, `delivery-gate app source remove <name>`, and `delivery-gate preset update [ref] --source <name>`.
- **Local disk registration (`local`):** Personal hooks and host adapters registered from disk without a Git repository.
  - Choose `local` for personal hooks, experiments, or host-only adapters.
  - **Warning:** Local app register, update, and remove actions require explicit owner confirmation (`--confirm-owner`).
  - Run `delivery-gate app register ~/my-hooks/custom-hook --confirm-owner` to register or update a local app.
  - Run `delivery-gate app remove <name> --confirm-owner` to delete a local app.
  - Run `delivery-gate app list` to view `[official]`, `[<source>]`, or `[local]` source indicators.
  - Run `delivery-gate preset import <file> --name <name>` to install or update a `local/<name>` preset.

### Snapshot, Update, and Guard Rules

- `delivery-gate app register` copies validated files into `$DELIVERY_GATE_HOME/apps/<name>/` and keeps apps working across `git` branch switches and cleans.
- Editing files in the original source folder does not take effect until you re-run `delivery-gate app register <path> --confirm-owner`.
- **Warning:** Modifying registered files inside `$DELIVERY_GATE_HOME/apps/<name>/` without re-registration blocks every run with `TAMPER_DETECTED`.
- `delivery-gate app update` skips local apps; `delivery-gate preset update` refreshes `official` and `sources.json` presets without reinstalling running apps.
- `core/guard_engine.py` returns `ask` on `app register`, `app remove`, `app install`, `app update`, `app source add|remove`, and `preset import|update`, even with `--confirm-owner`.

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
