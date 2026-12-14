# Delivery Gate Workspace & Delivery Boundaries

- **Isolated workspaces:** Host git checkouts are read-only. Edit code, run tests, commit, and push only inside a leased `dev-slots` container or `local-worktree` worktree.
- **MCP file tools:** Use `delivery-gate-ro` and `delivery-gate-rw` MCP tools for structured reads and edits. Never pass or log `lease_token` values.
- **Slotless `@main` inspection:** Inspect default-branch files without leasing a workspace. Call `slot_read`, `slot_grep`, `slot_glob`, or `slot_diff` with `slot="@main"`.
- **Coordinator barrier:** A `USER_EXPLICIT` coordinator session cannot edit repository or worktree files directly when `gates.pr_gate_required` is true. Delegate implementation to `deliver.py` or `swarm` workers on `workspace: "inherit"`.
- **Config, presets, and hooks:** Use `.delivery-gate/config.json` (`version: 1 | 2`). Inspect resolved `presets[]` with `delivery-gate config get --resolved` and list extensions with `delivery-gate app list`. Configure typed `hooks[]` (`before`/`after`, `sync`/`async`, including `self-review`) without shell commands.
- **Vertical slices & diff budget:** Keep each slice within `gates.size` (`prod <= 600` lines / `24576` bytes, `test <= 1500` lines / `61440` bytes). On `SLICE_TOO_LARGE`, capture `slot_diff` and run `Slice Triage Auditor` without `git reset --hard`.
- **Merge gate:** Never bypass `delivery-gate` or `pr-gate`. Check status with `delivery-gate <PR> --repo <owner>/<repo>` and merge only via `delivery-gate <PR> --merge`.
- **Protected perimeter:** Never edit `.delivery-gate/**`, `.handbook/**`, `$DELIVERY_GATE_HOME/**`, `$PR_GATE_STATE_DIR/**`, `~/.ssh/**`, `~/.gemini/config/**`, or `.github/workflows/**` directly.
- **Controlled prose:** Write all chat replies, docs, comments, commit messages, and tickets in ASD-STE100 style. State one idea per sentence, use active voice, and keep steps `<= 20` words.
