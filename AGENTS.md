# hanzhad/delivery-gate

Merge gate for pull requests and delivery engine for isolated workspaces using a Ports-and-Adapters architecture.

## Architecture Boundaries

Keep the repository separated into three layers:

- `core/`: Pure domain logic (`models.py`, `ports.py`, `config.py`, `gate_engine.py`, `hook_engine.py`, `mcp_engine.py`, `state_store.py`, `delivery_engine.py`, `diff_policy.py`, `guard_engine.py`).
  - Do not add `subprocess`, `shutil`, `urllib`, `socket`, `gh`, `ssh`, harness logic, or repo-specific policy to `core/`.
  - Keep `core/` limited to frozen domain models, runtime-checkable protocols, and stdlib-only engines.
  - Verify vendor, harness, and stdlib boundaries with `tests/test_core_purity.py`.
- `adapters/`: Thin transport implementations of `core/ports.py` (`forges/`, `workspaces/`, `reviewers/`, `trackers/`, `harnesses/`, `apps/`, `local_sync.py`).
  - Support `agent-devcontainers` (`devcontainer-orchestrator` Operator JSON API) and `local-worktree` workspaces under `adapters/workspaces/`.
  - Expose five pure gate MCP tools (`delivery-gate-ro`: `pr_gate_status`, `gate_config_get`; `delivery-gate-rw`: `gate_merge`, `gate_config_set`, `gate_override_set`) and two-layer `guard.py` under `adapters/harnesses/antigravity/`.
  - Configure adapter behavior under adapter `options` with safe defaults (`forge.options.approve_on_merge`, `forge.options.protect_workflows`, `forge.options.guard_protected_paths`).
  - Keep gate verdicts and domain policies out of `adapters/`.
- Extensions (`apps`, `hooks[]`, external presets): Repo-specific policies, security audits (such as workflow checks), and preset bundles.
  - Implement repo-specific checks with typed `hooks[]` (`before`/`after`, `sync`/`async`, monotonic verdict lattice).
  - Publish preset bundles in external repositories such as `hanzhad/delivery-gate-presets`.
  - Never ship built-in presets in `hanzhad/delivery-gate`.

## Delivery & Safety Rules

- **Warning:** Never run `gh pr merge` (with or without `--admin`).
- Merge pull requests only via `gate_merge` (`delivery-gate-rw`, with `confirm_owner: true` after owner confirmation on `NEEDS_OWNER`) or `delivery-gate <PR> --merge` with `--match-head-commit`.
- **Warning:** Never log, print, or pass `lease_token` values.
- Edit files, run tests, commit, and push only inside a leased `agent-devcontainers` slot (`agent-mcp`) or `local-worktree` worktree.
- Park or release active slots before stopping so the `Stop` hook exits without `decision: "continue"`.

## Verification

Run these commands inside the leased workspace before opening a pull request:

```bash
python3 -m unittest discover -s tests -v
python3 -m unittest tests/test_core_purity.py -v
python3 -m compileall -q core adapters scripts tests
shellcheck bin/pr-gate bin/delivery-gate
python3 scripts/scan.py --tree .
python3 scripts/scan.py --history
./bin/delivery-gate diff-check
```

## Commits & Prose

- Use Conventional Commits (`feat(...)`, `fix(...)`, `refactor(...)`, `docs(...)`, `chore(...)`).
- Write documentation, comments, commit messages, and pull requests in ASD-STE100 English.
- State one idea per sentence and use active voice.
- Keep procedural steps to `<= 20` words and descriptive sentences to `<= 25` words.
