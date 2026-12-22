# hanzhad/delivery-gate

Merge-gate, guard, and skill-policy engine for isolated workspaces and host-global agent environments.

## Mental Model

| Concept | Values | Role |
|---|---|---|
| `source` | `official`, `<source>`, `local` | Trust origin of an installed app or preset. |
| `scope` | `project`, `global` | Activation target (`.delivery-gate/config.json` or `$DELIVERY_GATE_HOME/config.json`). |
| `provides` | `workspace`, `forge`, `tracker`, `reviewer`, `hooks`, `guard`, `harness`, `skill` | Capabilities declared in `app.json` (`skill` enforces zero code). |
| `preset` | `<provider>/<name>` | Composes apps, defaults, and optional `AGENTS.md` guidance. |

## Architectural Principles

1. **Pure Core (`internal/core/`):** Keep `internal/core/` strictly stdlib-only without vendor, IDE, forge, tracker, or app names.
   - Maintain pure domain logic in `internal/core/` (`models.go`, `ports.go`, `config.go`, `gate_engine.go`, `hook_engine.go`, `mcp_engine.go`, `state_store.go`, `diff_policy.go`, `guard_engine.go`).
   - Never import `internal/runtime`, `os/exec`, `net`, `net/http`, `gh`, `ssh`, or vendor tokens into `internal/core/`.
   - Never introduce domain concepts (`docs_only`, `.github/workflows/**`, `[test-writer] `, `Acceptance Criteria`, `EXECUTORS`, `gitlab`, `sentry`, `task-spec`) into `internal/core/`.
   - Declare only live hook stages and port methods invoked by production code.
   - Verify core purity with `internal/core/purity_test.go`.
2. **Pure Adapters (`internal/runtime/` + external apps):** Keep `internal/runtime/` a generic `api_version: 1` host, trust, and CLI layer without app names, vendor tokens, or domain logic.
   - Maintain the stdlib host layer in `internal/runtime/` (`trust.go`, `marketplace.go`, `app_host.go`, `cli_env.go`, `local_sync.go`, `cli.go`).
   - Execute external workspace, forge, tracker, reviewer, hook, and harness apps as `api_version: 1` JSON-over-stdio subprocesses.
   - Verify every installed app and preset by `sha256` against `$DELIVERY_GATE_HOME/apps.lock.json`.
   - Expose five pure gate MCP tools (`delivery-gate-ro`: `pr_gate_status`, `gate_config_get`; `delivery-gate-rw`: `gate_merge`, `gate_config_set`, `gate_override_set`).
   - Ship zero built-in adapters, fallback evaluators, or presets in `hanzhad/delivery-gate`.
   - Separate infrastructure failures (`BLOCKED_INFRA`) from invalid contracts or findings (`INVALID` / `FINDINGS`) at every adapter boundary.
   - Reject `https://` URLs in repository configs and presets.
   - Allow global `$DELIVERY_GATE_HOME/.env` only as a non-symlink `0600` file scoped to globally-enabled apps, and inject secrets through manifest `env_allowlist` or `env_prefixes` (`OS < repo .env < global .env` for global apps; project-only apps read only `<repo>/.delivery-gate/.env`).
3. **Segregated Apps:** Each external app owns one domain and installs standalone under `$DELIVERY_GATE_HOME/apps/<name>/` and `apps.lock.json`.
   - Never add `extends`, `dependencies`, or `requires_apps` in `app.json`.
   - Never reference sibling apps, foreign kinds, or external domains inside an app.
4. **Composition Only via Presets & Config:** Combine `workspace`, `forge`, `tracker`, `reviewer`, `hooks`, `guard`, and `skill` apps exclusively through `presets[]` (depth `<= 3`), `.delivery-gate/config.json`, or `$DELIVERY_GATE_HOME/config.json`.
   - Keep reusable base blocks in `delivery-gate-apps` and personal compositions in `delivery-gate-personal-presets`.
   - Enforce global guards in both Layer A and Layer B; never allow repository configs to disable or weaken global guards.
   - Evaluate `guard.ask_rules` with `exec_only: true` strictly against unwrapped command segments of `exec_tools`.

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
- `internal/core/guard_engine.go` returns `ask` on `app register`, `app remove`, `app install`, `app update`, `app source add|remove`, `config set`, and `preset import|update|remove`, even with `--confirm-owner` or `-g`/`--global`.

## Delivery & Safety Rules

- **Warning:** Never run `gh pr merge` (with or without `--admin`).
- Call `pr_gate_status`, then call `gate_merge` (or `delivery-gate <PR> --merge`) autonomously when the verdict is `OK`.
- Do not ask the owner before merging an `OK` pull request.
- Pause and ask the owner only on `NEEDS_OWNER` (`confirm_owner: true` after confirmation), `CIRCUIT_BREAKER`, `PR_TOO_LARGE`, or `BLOCKED_INFRA`.
- **Warning:** Never log, print, or pass `lease_token` values.
- Edit files, run tests, commit, and push only inside a leased workspace slot or worktree.
- Park or release active slots before stopping.

## Verification

Run these commands inside the leased workspace before opening a pull request:

```bash
go vet ./...
go test -race ./...
(cd sdk && go vet ./... && go test -race ./...)
python3 -m unittest discover -s tests -v
python3 -m compileall -q scripts tests
shellcheck bin/delivery-gate install.sh
python3 scripts/scan.py --tree .
python3 scripts/scan.py --history
./bin/delivery-gate app run diff-budget run
```

## Commits & Prose

- Use Conventional Commits (`feat(...)`, `fix(...)`, `refactor(...)`, `docs(...)`, `chore(...)`).
- Write all documentation, comments, commit messages, and pull requests in ASD-STE100 English.
- State one idea per sentence, use active voice, and keep procedural steps `<= 20` words.
