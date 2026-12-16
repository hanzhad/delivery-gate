"""Acceptance and regression tests for Slice 1C: GatePolicy options, ReviewEvalContext, and marketplace defaults."""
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
    ChangedFile, CheckResult, ForgeConfig, GatePolicy, PRSnapshot,
    ProjectConfig, ReviewEvalContext, ReviewerVerdict, SizePolicy,
    WorkspaceConfig,
)
from core.state_store import StateStore
from runtime import cli, marketplace as mkt

SHA_A, SHA_BASE = "a" * 40, "0" * 40
EXEC_BODY = "Summary\n<!-- EXECUTORS:START -->\n- agent-1\n<!-- EXECUTORS:END -->\n"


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

    def test_gate_policy_validation_serialization_weakening_and_directives(self) -> None:
        raw = {
            "version": 1,
            "kind": "repo",
            "workspace": {"kind": "local-worktree"},
            "forge": {"kind": "github", "repo": "acme/repo"},
            "gates": {
                "protected_path_globs": ["deploy/**", ".github/workflows/**"],
                "protected_branch_globs": ["prod/*", "release/**"],
                "require_owner_labels": ["owner-gate", "sec-review"],
                "manual_merge_labels": ["freeze", "do-not-merge"],
            },
        }
        cfg = cfg_mod.parse_config(raw, Path("/tmp/repo"))
        self.assertEqual(cfg.gates.protected_path_globs, ("deploy/**", ".github/workflows/**"))
        self.assertEqual(cfg.gates.protected_branch_globs, ("prod/*", "release/**"))
        self.assertEqual(cfg.gates.require_owner_labels, ("owner-gate", "sec-review"))
        self.assertEqual(cfg.gates.manual_merge_labels, ("freeze", "do-not-merge"))

        ser = cfg_mod.gate_policy_to_dict(cfg.gates)
        self.assertEqual(ser["protected_path_globs"], ["deploy/**", ".github/workflows/**"])
        self.assertEqual(ser["protected_branch_globs"], ["prod/*", "release/**"])
        self.assertEqual(ser["require_owner_labels"], ["owner-gate", "sec-review"])
        self.assertEqual(ser["manual_merge_labels"], ["freeze", "do-not-merge"])

        # Validation rejections
        for key, bad_val in (
            ("protected_path_globs", ["/abs/path"]),
            ("protected_path_globs", ["../escape"]),
            ("protected_branch_globs", ["bad\\slash"]),
            ("require_owner_labels", ["   "]),
            ("manual_merge_labels", "not-a-list"),
        ):
            with self.subTest(key=key, bad_val=bad_val):
                bad_raw = {**raw, "gates": {**raw["gates"], key: bad_val}}  # type: ignore[dict-item]
                with self.assertRaises(cfg_mod.ConfigError):
                    cfg_mod.parse_config(bad_raw, Path("/tmp/repo"))

        # is_weakening_override: dropping any configured item weakens; superset (case-insensitive for labels) does not
        for key in ("protected_path_globs", "protected_branch_globs", "require_owner_labels", "manual_merge_labels"):
            cur = list(getattr(cfg.gates, key))
            self.assertTrue(cfg_mod.is_weakening_override({key: cur[:1]}, cfg.gates), key)
            self.assertFalse(cfg_mod.is_weakening_override({key: [*cur, "extra"]}, cfg.gates), key)
        self.assertFalse(cfg_mod.is_weakening_override({"require_owner_labels": ["OWNER-GATE", "SEC-REVIEW"]}, cfg.gates))
        self.assertFalse(cfg_mod.is_weakening_override({"manual_merge_labels": ["FREEZE", "DO-NOT-MERGE"]}, cfg.gates))

        # is_weakening_override against Phase 1 legacy defaults (no-review, hold/manual-merge, main/master/release/**)
        legacy_base = GatePolicy()
        for ovr, expected_weak in (
            ({"protected_branch_globs": ["main", "master"]}, True),
            ({"protected_branch_globs": ["prod/*"]}, True),
            ({"protected_branch_globs": ["main", "master", "release/*"]}, True),
            ({"protected_branch_globs": ["main", "master", "release/**"]}, False),
            ({"protected_branch_globs": ["main", "master", "release/**", "prod/*"]}, False),
            ({"require_owner_labels": ["custom-only"]}, True),
            ({"require_owner_labels": ["NO-REVIEW"]}, False),
            ({"require_owner_labels": ["no-review", "custom"]}, False),
            ({"manual_merge_labels": ["hold"]}, True),
            ({"manual_merge_labels": ["freeze"]}, True),
            ({"manual_merge_labels": ["Hold", "MANUAL-MERGE"]}, False),
            ({"manual_merge_labels": ["hold", "manual-merge", "freeze"]}, False),
        ):
            with self.subTest(ovr=ovr):
                self.assertEqual(cfg_mod.is_weakening_override(ovr, legacy_base), expected_weak)

        # extract_pr_strengthen_directives custom vs legacy fallback
        self.assertEqual(
            cfg_mod.extract_pr_strengthen_directives("", ["Freeze"], manual_merge_labels=("freeze",)),
            {"merge_policy": "manual"},
        )
        self.assertEqual(
            cfg_mod.extract_pr_strengthen_directives("", ["hold"], manual_merge_labels=("freeze",)),
            {},
        )
        self.assertEqual(cfg_mod.extract_pr_strengthen_directives("", ["manual-merge"]), {"merge_policy": "manual"})
        self.assertEqual(cfg_mod.extract_pr_strengthen_directives("<!-- gate: merge = manual -->", []), {"merge_policy": "manual"})

    def test_gate_engine_uses_policy_lists_fallbacks_and_review_context(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, forge = StateStore(root / "state"), self._make_forge()
            captured: list[ReviewEvalContext] = []

            class _CapReviewer:
                kind = "cap"
                def format_rollup_bypass_marker(self, head_sha, slice_count): return None
                def evaluate(self, pr, context):
                    captured.append(context)
                    return ReviewerVerdict("CLEAN", "ok")

            cfg = ProjectConfig(
                version=1,
                kind="repo",
                project_root=root,
                workspace=WorkspaceConfig("local-worktree"),
                forge=ForgeConfig("github", "acme/repo", "main"),
                gates=GatePolicy(
                    ci_required=True,
                    linter_required=False,
                    protected_path_globs=("deploy/**",),
                    protected_branch_globs=("prod/*",),
                    require_owner_labels=("owner-gate",),
                    manual_merge_labels=("freeze",),
                    size=SizePolicy(max_prod_lines=100),
                ),
            )
            base_pr = PRSnapshot(
                repo="acme/repo", number=10, state="OPEN", is_draft=False, mergeable="MERGEABLE",
                head_ref="feat/x", head_sha=SHA_A, base_ref="main", base_sha=SHA_BASE,
                title="feat", body=EXEC_BODY, author="dev",
                changed_files=(ChangedFile("app.py", 1, 0, 10),),
                checks=(CheckResult("ci", "completed", "success"),),
            )

            # 1. ReviewEvalContext populates base_sha and effective_size
            v_ok = ge.decide_pr_gate(base_pr, cfg, forge=forge, state=state, reviewers=[_CapReviewer()])
            self.assertEqual(v_ok.status, "OK")
            self.assertEqual(len(captured), 1)
            self.assertEqual(captured[0].base_sha, SHA_BASE)
            self.assertEqual(captured[0].effective_size, cfg.gates.size)

            # 2. protected_path_globs triggers NEEDS_OWNER
            pr_prot = PRSnapshot(**{**base_pr.__dict__, "changed_files": (ChangedFile("deploy/prod.yml", 1, 0, 10),)})
            v_prot = ge.decide_pr_gate(pr_prot, cfg, forge=forge, state=state)
            self.assertEqual(v_prot.status, "NEEDS_OWNER")
            self.assertIn("workflows", v_prot.details["owner_causes"])

            # 3. require_owner_labels triggers NEEDS_OWNER (custom vs legacy fallback)
            pr_lbl = PRSnapshot(**{**base_pr.__dict__, "labels": ("Owner-Gate",)})
            v_lbl = ge.decide_pr_gate(pr_lbl, cfg, forge=forge, state=state)
            self.assertEqual(v_lbl.status, "NEEDS_OWNER")
            self.assertFalse(v_lbl.details["receipt_eligible"])
            self.assertIn("no_review_label", v_lbl.details["owner_causes"])

            cfg_legacy = ProjectConfig(
                version=1, kind="repo", project_root=root,
                workspace=WorkspaceConfig("local-worktree"),
                forge=ForgeConfig("github", "acme/repo", "main"),
                gates=GatePolicy(ci_required=False, linter_required=False),
            )
            pr_legacy_nr = PRSnapshot(**{**base_pr.__dict__, "labels": ("no-review",)})
            self.assertEqual(ge.decide_pr_gate(pr_legacy_nr, cfg_legacy, forge=forge, state=state).status, "NEEDS_OWNER")

            # 4. manual_merge_labels triggers READY_NO_MERGE (custom vs legacy fallback)
            pr_man = PRSnapshot(**{**base_pr.__dict__, "labels": ("Freeze",)})
            self.assertEqual(ge.decide_pr_gate(pr_man, cfg, forge=forge, state=state).status, "READY_NO_MERGE")
            pr_hold = PRSnapshot(**{**base_pr.__dict__, "labels": ("hold",)})
            self.assertEqual(ge.decide_pr_gate(pr_hold, cfg, forge=forge, state=state).status, "OK")
            self.assertEqual(ge.decide_pr_gate(pr_hold, cfg_legacy, forge=forge, state=state).status, "READY_NO_MERGE")

            # 5. protected_branch_globs in init_staging / check_staging + legacy fallback
            with self.assertRaises(ValueError):
                ge.init_staging("acme/repo", "prod/eu", cfg, forge=forge, state=state)
            rec = ge.init_staging("acme/repo", "staging/eu", cfg, forge=forge, state=state)
            self.assertEqual(rec.staging_branch, "staging/eu")
            self.assertEqual(ge.check_staging("acme/repo", "prod/eu", cfg, state=state, forge=forge).status, "FIX_CONTRACT")
            with self.assertRaises(ValueError):
                ge.init_staging("acme/repo", "release/v1", cfg_legacy, forge=forge, state=state)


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

            # Fallback when default_apps and default_harness are omitted from index.json
            routes_fb = dict(routes)
            fb_apps = dict(apps_meta)
            for fb_name, fb_prov in (("local-worktree", ["workspace"]), ("antigravity", ["harness"])):
                fb_code = harness_code.replace(b"['harness']", json.dumps(fb_prov).encode("utf-8"))
                mf = _jb({
                    "schema": 1, "api_version": 1, "name": fb_name, "version": "1.0.0",
                    "provides": fb_prov, "entrypoint": "main.py", "files": {"main.py": _sha(fb_code)},
                })
                routes_fb[base + f"apps/{fb_name}/app.json"] = mf
                routes_fb[base + f"apps/{fb_name}/main.py"] = fb_code
                fb_apps[fb_name] = {
                    "version": "1.0.0", "provides": fb_prov,
                    "manifest_url": base + f"apps/{fb_name}/app.json", "manifest_sha256": _sha(mf),
                }
            routes_fb[idx_url] = _jb({"schema": 1, "apps": fb_apps})
            home2 = Path(tmp) / "h2"
            out2 = mkt.run_setup(
                home2,
                official_index_url=idx_url,
                http_get=lambda req, timeout=30.0: _FakeResp(routes_fb[req.full_url]),
            )
            self.assertEqual(out2["apps"], ["local-worktree", "antigravity"])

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


if __name__ == "__main__":
    unittest.main()
