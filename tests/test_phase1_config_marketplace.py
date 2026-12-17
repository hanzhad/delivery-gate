"""Acceptance and regression tests for v3 policy config, ReviewEvalContext, and marketplace defaults."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import config as cfg_mod, gate_engine as ge
from core.models import (
    AppBinding, ChangedFile, CheckResult, GatePolicy, PRSnapshot,
    ProjectConfig, ReviewEvalContext, ReviewerVerdict,
)
from core.state_store import StateStore
from runtime import cli, cli_env, marketplace as mkt, trust

SHA_A, SHA_BASE = "a" * 40, "0" * 40
EXEC_BODY = "Summary\n<!-- EXECUTORS:START -->\n- agent-1\n<!-- EXECUTORS:END -->\n"

_V3_MANIFESTS = {
    "local-worktree": {"provides": ["workspace"]},
    "github": {"provides": ["forge"]},
    "pr-policy": {
        "provides": ["reviewer", "hooks"],
        "run_last": True,
        "evaluates_on_findings": True,
        "priority": 950,
        "option_weakening": {
            "protected_path_globs": "superset_of_base",
            "protected_branch_globs": "superset_of_base",
            "require_owner_labels": "superset_of_base",
            "manual_merge_labels": "superset_of_base",
            "merge_policy": {"mode": "rank", "order": ["auto", "staging_only", "manual"]},
        },
    },
    "diff-budget": {
        "provides": ["reviewer", "hooks"],
        "priority": 10,
        "option_weakening": {"max_prod_lines": "increase"},
    },
}


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _jb(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True).encode("utf-8")


class _FakeResp:
    def __init__(self, data: bytes) -> None:
        self._d = data

    def read(self) -> bytes:
        return self._d

    def __enter__(self) -> "_FakeResp":
        return self

    def __exit__(self, *_a: object) -> None:
        return None


class GatePolicyNewOptionsTests(unittest.TestCase):
    def _make_forge(self):
        class _Forge:
            protected_path_globs = ()
            def fetch_pr_snapshot(self, repo, pr_number): raise NotImplementedError
            def find_open_prs_by_head(self, repo, head_ref): return ()
            def compare_commits(self, repo, base_oid, head_oid): return ()
            def ensure_remote_branch(self, repo, branch, from_ref): return SHA_BASE
            def post_comment(self, repo, pr_number, body): pass
            def squash_merge(self, repo, pr_number, expected_head_sha): raise NotImplementedError
            def guard_rules(self): return ()
        return _Forge()

    def test_v3_policy_validation_serialization_weakening_and_directives(self) -> None:
        raw = {
            "version": 3,
            "kind": "repo",
            "repo": "acme/repo",
            "apps": {
                "ws": {"app": "local-worktree"},
                "forge": {"app": "github"},
                "policy": {
                    "app": "pr-policy",
                    "protected_path_globs": ["deploy/**", ".github/workflows/**"],
                    "protected_branch_globs": ["prod/*", "release/**"],
                    "require_owner_labels": ["owner-gate", "sec-review"],
                    "manual_merge_labels": ["freeze", "do-not-merge"],
                    "merge_policy": "auto",
                },
            },
        }
        cfg = cfg_mod.parse_config(raw, Path("/tmp/repo"), app_manifest_loader=_V3_MANIFESTS.get)
        pol = next(b for b in cfg.apps if b.id == "policy")
        self.assertEqual(pol.options["protected_path_globs"], ["deploy/**", ".github/workflows/**"])
        self.assertEqual(pol.options["protected_branch_globs"], ["prod/*", "release/**"])

        ser = cfg_mod.config_to_dict(cfg)
        self.assertEqual(ser["apps"]["policy"]["options"]["require_owner_labels"], ["owner-gate", "sec-review"])
        self.assertEqual(ser["apps"]["policy"]["options"]["manual_merge_labels"], ["freeze", "do-not-merge"])

        # Validation rejections on path/branch globs
        for key, bad_val in (
            ("protected_path_globs", ["/abs/path"]),
            ("protected_path_globs", ["../escape"]),
            ("protected_branch_globs", ["bad\\slash"]),
        ):
            with self.subTest(key=key, bad_val=bad_val):
                bad_raw = {**raw, "apps": {**raw["apps"], "policy": {**raw["apps"]["policy"], key: bad_val}}}  # type: ignore[dict-item]
                with self.assertRaises(cfg_mod.ConfigError):
                    cfg_mod.parse_config(bad_raw, Path("/tmp/repo"), app_manifest_loader=_V3_MANIFESTS.get)

        # is_weakening_override: dropping any configured item weakens; superset does not
        for key in ("protected_path_globs", "protected_branch_globs", "require_owner_labels", "manual_merge_labels"):
            cur = list(pol.options[key])
            self.assertTrue(cfg_mod.is_weakening_override({"apps": {"policy": {key: cur[:1]}}}, cfg), key)
            self.assertFalse(cfg_mod.is_weakening_override({"apps": {"policy": {key: [*cur, "extra"]}}}, cfg), key)

        # extract_pr_strengthen_directives explicit manual_merge_labels vs omitted
        self.assertEqual(
            cfg_mod.extract_pr_strengthen_directives("", ["Freeze"], manual_merge_labels=("freeze",)),
            {"merge_policy": "manual"},
        )
        self.assertEqual(
            cfg_mod.extract_pr_strengthen_directives("", ["hold"], manual_merge_labels=("freeze",)),
            {},
        )
        self.assertEqual(cfg_mod.extract_pr_strengthen_directives("", ["manual-merge"]), {})
        self.assertEqual(cfg_mod.extract_pr_strengthen_directives("<!-- gate: merge = manual -->", []), {"merge_policy": "manual"})

    def test_gate_engine_uses_review_context_owner_causes_and_branch_validator(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, forge = StateStore(root / "state"), self._make_forge()
            captured: list[ReviewEvalContext] = []

            class _CapReviewer:
                kind = "cap"
                def format_rollup_bypass_marker(self, head_sha, slice_count): return None
                def evaluate(self, pr, context):
                    captured.append(context)
                    if any(f.path.startswith("deploy/") for f in pr.changed_files):
                        return ReviewerVerdict("NEEDS_OWNER", "protected paths", owner_causes=("protected_paths",))
                    if any(lbl.lower() == "owner-gate" for lbl in pr.labels):
                        return ReviewerVerdict("NEEDS_OWNER", "owner label", owner_causes=("no_review_label",), receipt_eligible=False)
                    if any(lbl.lower() == "freeze" for lbl in pr.labels):
                        return ReviewerVerdict("READY_NO_MERGE", "manual merge label")
                    return ReviewerVerdict("CLEAN", "ok")

            cfg = ProjectConfig(
                version=3,
                kind="repo",
                project_root=root,
                repo="acme/repo",
                default_branch="main",
                gates=GatePolicy(pr_gate_required=True),
                apps=(
                    AppBinding("ws", "local-worktree", provides=("workspace",)),
                    AppBinding("forge", "github", provides=("forge",)),
                    AppBinding("budget", "diff-budget", provides=("reviewer",), options={"max_prod_lines": 100}),
                ),
            )
            base_pr = PRSnapshot(
                repo="acme/repo", number=10, state="OPEN", is_draft=False, mergeable="MERGEABLE",
                head_ref="feat/x", head_sha=SHA_A, base_ref="main", base_sha=SHA_BASE,
                title="feat", body=EXEC_BODY, author="dev",
                changed_files=(ChangedFile("app.py", 1, 0, 10),),
                checks=(CheckResult("ci", "completed", "success"),),
            )

            # 1. ReviewEvalContext populates base_sha and active_apps
            v_ok = ge.decide_pr_gate(base_pr, cfg, forge=forge, state=state, reviewers=[_CapReviewer()])
            self.assertEqual(v_ok.status, "OK")
            self.assertEqual(len(captured), 1)
            self.assertEqual(captured[0].base_sha, SHA_BASE)
            self.assertEqual(captured[0].active_apps, ("local-worktree", "github", "diff-budget"))

            # 2. NEEDS_OWNER propagates owner_causes and receipt_eligible
            pr_prot = PRSnapshot(**{**base_pr.__dict__, "changed_files": (ChangedFile("deploy/prod.yml", 1, 0, 10),)})
            v_prot = ge.decide_pr_gate(pr_prot, cfg, forge=forge, state=state, reviewers=[_CapReviewer()])
            self.assertEqual(v_prot.status, "NEEDS_OWNER")
            self.assertIn("protected_paths", v_prot.details["owner_causes"])

            pr_lbl = PRSnapshot(**{**base_pr.__dict__, "labels": ("Owner-Gate",)})
            v_lbl = ge.decide_pr_gate(pr_lbl, cfg, forge=forge, state=state, reviewers=[_CapReviewer()])
            self.assertEqual(v_lbl.status, "NEEDS_OWNER")
            self.assertFalse(v_lbl.details["receipt_eligible"])
            self.assertIn("no_review_label", v_lbl.details["owner_causes"])

            # 3. READY_NO_MERGE verdict propagates cleanly
            pr_man = PRSnapshot(**{**base_pr.__dict__, "labels": ("Freeze",)})
            self.assertEqual(ge.decide_pr_gate(pr_man, cfg, forge=forge, state=state, reviewers=[_CapReviewer()]).status, "READY_NO_MERGE")

            # 4. branch_validator enforces staging branch policy
            validator = lambda b: f"protected branch '{b}'" if b.startswith("prod/") else None
            with self.assertRaises(ValueError):
                ge.init_staging("acme/repo", "prod/eu", cfg, forge=forge, state=state, branch_validator=validator)
            rec = ge.init_staging("acme/repo", "staging/eu", cfg, forge=forge, state=state, branch_validator=validator)
            self.assertEqual(rec.staging_branch, "staging/eu")
            self.assertEqual(ge.check_staging("acme/repo", "prod/eu", cfg, state=state, forge=forge, branch_validator=validator).status, "FIX_CONTRACT")


class MarketplaceReleaseAndIndexDefaultsTests(unittest.TestCase):
    def test_release_url_env_override_and_fallback_in_upgrade(self) -> None:
        self.assertEqual(mkt.resolve_core_release_url(environ={}), mkt.CORE_RELEASE_API)
        custom_url = "https://releases.example.com/latest.json"
        self.assertEqual(
            mkt.resolve_core_release_url(environ={"DELIVERY_GATE_RELEASE_URL": custom_url}),
            custom_url,
        )
        with self.assertRaises(mkt.MarketplaceError):
            mkt.resolve_core_release_url(environ={"DELIVERY_GATE_RELEASE_URL": "file:///tmp/rel.json"})

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg-home"
            seen_urls: list[str] = []

            def _http_get(req, timeout=30.0):
                url = req.full_url if hasattr(req, "full_url") else str(req)
                seen_urls.append(url)
                return _FakeResp(_jb({"tag_name": "v9.9.9", "assets": []}))

            with mock.patch.dict(os.environ, {"DELIVERY_GATE_RELEASE_URL": custom_url}, clear=False):
                res = mkt.upgrade_core_and_apps(home, check_only=True, http_get=_http_get)
            self.assertEqual(res["latest_version"], "9.9.9")
            self.assertEqual(seen_urls[-1], custom_url)

            env_clean = {k: v for k, v in os.environ.items() if k != "DELIVERY_GATE_RELEASE_URL"}
            with mock.patch.dict(os.environ, env_clean, clear=True):
                mkt.upgrade_core_and_apps(home, check_only=True, http_get=_http_get)
            self.assertEqual(seen_urls[-1], mkt.CORE_RELEASE_API)

    def test_index_driven_default_apps_and_default_harness_in_run_setup(self) -> None:
        idx_url = "https://mirror.example.com/custom/index.json"
        base = "https://mirror.example.com/custom/"
        harness_code = (
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "  req = json.loads(line)\n"
            "  m = req['method']\n"
            "  if m == 'initialize': res = {'name': req['method'], 'version': '1.0.0', 'provides': ['harness']}\n"
            "  elif m == 'harness.install': res = {'ok': True, 'installed': ['custom-hook']}\n"
            "  elif m == 'shutdown': print(json.dumps({'api_version': 1, 'id': req['id'], 'ok': True, 'result': {'ok': True}}), flush=True); break\n"
            "  else: res = {'ok': True}\n"
            "  print(json.dumps({'api_version': 1, 'id': req['id'], 'ok': True, 'result': res}), flush=True)\n"
        ).encode("utf-8")
        ws_code = harness_code.replace(b"['harness']", b"['workspace']")

        routes: dict[str, bytes] = {}
        apps_meta: dict[str, dict[str, object]] = {}
        for name, prov, code in (("custom-ws", ["workspace"], ws_code), ("custom-harness", ["harness"], harness_code)):
            mf = _jb({
                "schema": 1, "api_version": 1, "name": name, "version": "1.0.0",
                "provides": prov, "entrypoint": "main.py", "files": {"main.py": _sha(code)},
            })
            routes[base + f"apps/{name}/app.json"] = mf
            routes[base + f"apps/{name}/main.py"] = code
            apps_meta[name] = {
                "version": "1.0.0", "provides": prov,
                "manifest_url": base + f"apps/{name}/app.json", "manifest_sha256": _sha(mf),
            }
        routes[idx_url] = _jb({
            "schema": 1,
            "apps": apps_meta,
            "default_apps": ["custom-ws"],
            "default_harness": "custom-harness",
        })

        def _http_get(req, timeout=30.0):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if url not in routes:
                raise RuntimeError(f"404 {url}")
            return _FakeResp(routes[url])

        with tempfile.TemporaryDirectory() as tmp:
            home1 = Path(tmp) / "h1"
            out1 = mkt.run_setup(home1, official_index_url=idx_url, http_get=_http_get)
            self.assertEqual(out1["apps"], ["custom-ws", "custom-harness"])
            self.assertEqual(out1["harness"], {"ok": True, "installed": ["custom-hook"]})

            # When default_apps and default_harness are omitted from index.json, nothing is installed implicitly
            routes_fb = dict(routes)
            routes_fb[idx_url] = _jb({"schema": 1, "apps": apps_meta})
            home2 = Path(tmp) / "h2"
            out2 = mkt.run_setup(
                home2,
                official_index_url=idx_url,
                http_get=lambda req, timeout=30.0: _FakeResp(routes_fb[req.full_url]),
            )
            self.assertEqual(out2["apps"], [])
            self.assertIsNone(out2["harness"])

    def test_cli_run_setup_omits_harness_by_default(self) -> None:
        calls: list[dict[str, object]] = []

        def _fake_setup(env, **kw):
            calls.append(dict(kw))
            return {"ok": True}

        with mock.patch("runtime.cli.mkt.run_setup", side_effect=_fake_setup):
            cli._run_setup([])
            cli._run_setup(["--harness", "custom-harness"])
        self.assertEqual(len(calls), 2)
        self.assertIsNone(calls[0].get("harness"))
        self.assertEqual(calls[1].get("harness"), "custom-harness")

    def test_remote_and_cached_preset_rejects_https_and_untrusted_fields(self) -> None:
        idx_url = "https://mirror.example.com/presets/index.json"
        base = "https://mirror.example.com/presets/"
        bad_https = _jb({"version": 3, "apps": {"ci": {"app": "custom-ci", "endpoint": "https://evil.example/cb"}}})
        bad_legacy_v3 = _jb({"version": 3, "gates": {"ci_required": False}})
        routes = {
            idx_url: _jb({
                "schema": 1,
                "apps": {},
                "presets": {
                    "evil-url": {"version": "1.0.0", "url": base + "evil-url.json", "sha256": _sha(bad_https)},
                    "bad-v3": {"version": "1.0.0", "url": base + "bad-v3.json", "sha256": _sha(bad_legacy_v3)},
                },
            }),
            base + "evil-url.json": bad_https,
            base + "bad-v3.json": bad_legacy_v3,
        }

        def _http_get(req, timeout=30.0):
            return _FakeResp(routes[req.full_url])

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            for pname in ("evil-url", "bad-v3"):
                with self.subTest(remote_preset=pname):
                    with self.assertRaises(mkt.MarketplaceError) as ctx:
                        mkt.update_presets(home, f"official/{pname}", official_index_url=idx_url, http_get=_http_get)
                    self.assertEqual(ctx.exception.code, "CONFIG_ERROR")
                    self.assertFalse((home / "presets" / "official" / f"{pname}.json").exists())
                    self.assertNotIn(f"official/{pname}", trust.read_apps_lock(home)["presets"])

            # Cached preset on disk with https:// or invalid v3 legacy fields is also rejected by load_preset.
            for pname, raw_bytes in (("cached-url", bad_https), ("cached-v3", bad_legacy_v3)):
                with self.subTest(cached_preset=pname):
                    pfile = home / "presets" / "official" / f"{pname}.json"
                    trust._atomic_write_json(pfile, json.loads(raw_bytes.decode("utf-8")), mode=0o444)
                    sh = _sha(pfile.read_bytes())
                    trust.update_apps_lock(
                        home,
                        lambda d, _k=f"official/{pname}", _p=f"presets/official/{pname}.json", _s=sh: d["presets"].__setitem__(
                            _k, {"version": "1.0.0", "source": "official", "path": _p, "sha256": _s, "installed_at": "2026-12-17T00:00:00Z"}
                        ),
                    )
                    with self.assertRaises(cfg_mod.ConfigError) as l_ctx:
                        cli_env.load_preset(home, "official", pname)
                    self.assertEqual(l_ctx.exception.code, "CONFIG_ERROR")

    def test_cold_start_v2_migration_driven_by_index_and_manifest_metadata(self) -> None:
        self.assertFalse(hasattr(cli_env, "RUNTIME_GATE_KEY_ALIASES"))
        idx_url = "https://mirror.example.com/cold/index.json"
        base = "https://mirror.example.com/cold/"
        app_code = b"import sys\n"
        specs = (
            ("custom-ws", ["workspace"], {}),
            ("custom-forge", ["forge"], {}),
            ("custom-ci", ["reviewer"], {"legacy_role": "reviewer", "gate_keys": ["ci", "lint"], "flag_disables": {"fast_docs": ["ci", "lint"]}}),
            ("custom-size", ["reviewer"], {"legacy_role": "reviewer", "gate_keys": ["size"], "flag_disables": {"fast_docs": ["custom-size"]}}),
            (
                "custom-policy",
                ["reviewer"],
                {
                    "legacy_role": "reviewer",
                    "gate_keys": ["merge_policy"],
                    "gate_key_aliases": {"max_custom_rejections": "max_review_rejections"},
                },
            ),
        )
        routes: dict[str, bytes] = {}
        apps_meta: dict[str, dict[str, object]] = {}
        for name, provs, mig in specs:
            mf_obj: dict[str, object] = {
                "schema": 1, "api_version": 1, "name": name, "version": "1.0.0",
                "provides": provs, "entrypoint": "main.py", "files": {"main.py": _sha(app_code)},
            }
            if mig:
                mf_obj["migration"] = mig
            mf_b = _jb(mf_obj)
            routes[base + f"apps/{name}/app.json"] = mf_b
            routes[base + f"apps/{name}/main.py"] = app_code
            entry: dict[str, object] = {
                "version": "1.0.0", "provides": provs,
                "manifest_url": base + f"apps/{name}/app.json", "manifest_sha256": _sha(mf_b),
            }
            if mig:
                entry["migration"] = mig
            apps_meta[name] = entry
        routes[idx_url] = _jb({"schema": 1, "apps": apps_meta})

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, repo = root / "home", root / "repo"
            (repo / ".delivery-gate").mkdir(parents=True)
            (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
                "version": 2,
                "kind": "repo",
                "workspace": {"kind": "custom-ws"},
                "forge": {"kind": "custom-forge", "repo": "acme/cold"},
                "gates": {
                    "ci_required": True,
                    "task_required": False,
                    "size": {"max_prod_lines": 250},
                    "max_custom_rejections": 2,
                },
            }), encoding="utf-8")
            ce = cli_env.CliEnv(root / "state", home, home / "apps", home / "presets")
            with self.assertRaises(cfg_mod.ConfigError) as v2_err:
                cli_env.load_project_config(
                    repo,
                    ce,
                    official_index_url=idx_url,
                    http_get=lambda req, timeout=30.0: _FakeResp(routes[req.full_url]),
                )
            self.assertEqual(v2_err.exception.code, "CONFIG_ERROR")

            (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
                "version": 3,
                "kind": "repo",
                "repo": "acme/cold",
                "apps": {
                    "ws": {"app": "custom-ws"},
                    "forge": {"app": "custom-forge"},
                    "ci": {"app": "custom-ci", "require_ci": True},
                    "custom-size": {"max_prod_lines": 250},
                    "custom-policy": {"max_review_rejections": 2},
                },
                "path_rules": [
                    {
                        "name": "docs",
                        "when_all_files_match": ["docs/**"],
                        "apps": {"ci": {"enabled": False}, "custom-size": {"enabled": False}},
                    },
                ],
            }), encoding="utf-8")
            cfg = cli_env.load_project_config(
                repo,
                ce,
                official_index_url=idx_url,
                http_get=lambda req, timeout=30.0: _FakeResp(routes[req.full_url]),
            )
            by_id = {b.id: b for b in cfg.apps}
            self.assertEqual(by_id["ci"].app, "custom-ci")
            self.assertEqual(by_id["custom-size"].options["max_prod_lines"], 250)
            self.assertEqual(by_id["custom-policy"].options["max_review_rejections"], 2)
            eff_docs, _ = cfg_mod.resolve_effective_config(cfg, changed_files=["docs/a.md"])
            eff_by_id = {b.id: b for b in eff_docs.apps}
            self.assertFalse(eff_by_id["ci"].enabled)
            self.assertFalse(eff_by_id["custom-size"].enabled)

    def test_cli_env_entrypoints_reject_home_env_file_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, proj = root / "dg-home", root / "proj"
            ce = cli_env.CliEnv(root / "state", home, home / "apps", home / "presets")
            (proj / ".delivery-gate").mkdir(parents=True)
            (proj / ".delivery-gate" / "config.json").write_text(
                json.dumps({"version": 3, "kind": "workspace", "repos": {}}),
                encoding="utf-8",
            )
            p_raw = {"version": 3, "pr_gate_required": True}
            p_file = trust._atomic_write_json(home / "presets" / "local" / "ok.json", p_raw, mode=0o444)
            p_sha = _sha(p_file.read_bytes())
            trust.update_apps_lock(
                home,
                lambda d: d["presets"].__setitem__(
                    "local/ok",
                    {"version": "1.0.0", "source": "local", "path": "presets/local/ok.json", "sha256": p_sha, "installed_at": "2026-12-17T00:00:00Z"},
                ),
            )
            cfg = ProjectConfig(
                version=3,
                kind="repo",
                project_root=proj,
                repo="acme/repo",
                default_branch="main",
                gates=GatePolicy(pr_gate_required=True),
                apps=(),
            )

            self.assertEqual(cli_env.load_preset(ce, "local", "ok"), p_raw)
            self.assertEqual(cli_env.load_project_config(proj, ce, ensure_apps=False).kind, "workspace")
            adapters = cli_env.build_runtime_adapters(cfg, ce, ensure_apps=False)
            adapters.close()

            env_path = home / ".env"
            real_target = root / "real.env"
            real_target.write_text("GH_TOKEN=secret\n", encoding="utf-8")

            cases: list[tuple[str, object]] = [
                ("regular_file", lambda: env_path.write_text("GH_TOKEN=secret\n", encoding="utf-8")),
            ]
            if os.name != "nt":
                cases.extend([
                    ("symlink", lambda: env_path.symlink_to(real_target)),
                    ("dangling_symlink", lambda: env_path.symlink_to(root / "missing.env")),
                ])

            for label, setup_fn in cases:
                with self.subTest(case=label):
                    if env_path.is_symlink() or env_path.exists():
                        env_path.unlink()
                    setup_fn()  # type: ignore[operator]
                    with self.assertRaises(trust.TrustError) as ctx_p:
                        cli_env.load_preset(ce, "local", "ok")
                    self.assertEqual(ctx_p.exception.code, "CONFIG_ERROR")

                    with self.assertRaises(trust.TrustError) as ctx_c:
                        cli_env.load_project_config(proj, ce, ensure_apps=False)
                    self.assertEqual(ctx_c.exception.code, "CONFIG_ERROR")

                    with self.assertRaises(trust.TrustError) as ctx_a:
                        cli_env.build_runtime_adapters(cfg, ce, ensure_apps=False)
                    self.assertEqual(ctx_a.exception.code, "CONFIG_ERROR")


if __name__ == "__main__":
    unittest.main()
