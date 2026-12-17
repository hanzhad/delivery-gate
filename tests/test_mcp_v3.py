"""Tests for v3 MCP engine contracts: effective_apps, effective_roles, gate_merge, and manifest-verified config/override tools."""

from __future__ import annotations

import hashlib
import io
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Sequence

from core import config as cfg_mod, mcp_engine as mcp
from core.config_migrate import MigrationSpec
from core.models import (
    ChangedFile,
    CheckResult,
    CircuitBreakerRecord,
    MergeOutcome,
    PRSnapshot,
    ProjectConfig,
    ReviewerVerdict,
)
from core.state_store import StateStore

SHA_A = "a" * 40
SHA_B = "b" * 40
SHA_MERGE = "e" * 40
SHA_64 = "ab" * 32

_MANIFESTS: dict[str, dict[str, Any]] = {
    "ws-app": {"provides": ["workspace"], "singleton": True, "priority": 50},
    "forge-app": {"provides": ["forge"], "singleton": True, "priority": 60},
    "tracker-app": {"provides": ["tracker"], "priority": 80},
    "check-app": {
        "provides": ["reviewer"],
        "priority": 20,
        "option_weakening": {"require_ci": "false", "lint_check": "any_change"},
    },
    "budget-app": {
        "provides": ["reviewer", "hooks"],
        "priority": 10,
        "option_weakening": {"max_prod_lines": "increase"},
    },
    "policy-app": {
        "provides": ["reviewer", "hooks"],
        "priority": 950,
        "run_last": True,
        "evaluates_on_findings": True,
        "option_weakening": {"merge_policy": {"mode": "rank", "order": ["auto", "staging_only", "manual"]}},
    },
}


def _manifest_loader(name: str) -> dict[str, Any] | None:
    return _MANIFESTS.get(name)


def _future_iso(hours: int = 2) -> str:
    return (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat().replace("+00:00", "Z")


def _v3_config(repo: str = "acme/example") -> dict[str, Any]:
    return {
        "version": 3,
        "kind": "repo",
        "repo": repo,
        "default_branch": "main",
        "pr_gate_required": True,
        "presets": [{"app": "org", "name": "std"}],
        "apps": {
            "ws": {"app": "ws-app"},
            "forge": {"app": "forge-app"},
            "issues": {"app": "tracker-app"},
            "ci": {"app": "check-app", "require_ci": True},
            "budget": {"app": "budget-app", "max_prod_lines": 600},
            "policy": {"app": "policy-app", "merge_policy": "auto"},
        },
        "path_rules": [
            {
                "name": "docs-only",
                "when_all_files_match": ["docs/**", "**/*.md"],
                "apps": {"ci": {"enabled": False}},
                "roles": {"tracker": {"enabled": False}},
            }
        ],
        "overrides": [],
    }


def _snap(**kw: Any) -> PRSnapshot:
    base: dict[str, Any] = dict(
        repo="acme/example",
        number=7,
        state="OPEN",
        is_draft=False,
        mergeable="MERGEABLE",
        head_ref="feat/v3-mcp",
        head_sha=SHA_A,
        base_ref="main",
        base_sha="0" * 40,
        title="feat: v3 mcp",
        body="summary",
        author="alice",
        changed_files=(ChangedFile("core/demo.py", 3, 0, 40),),
        checks=(CheckResult("ci", "completed", "success"),),
    )
    base.update(kw)
    return PRSnapshot(**base)


class _FakeForge:
    def __init__(self, snaps: PRSnapshot | Sequence[PRSnapshot], *, merge_outcome: MergeOutcome | None = None) -> None:
        self._seq = list(snaps) if isinstance(snaps, (list, tuple)) else [snaps]
        self._merge = merge_outcome or MergeOutcome(True, SHA_MERGE)
        self.merge_calls: list[tuple[str, int, str]] = []
        self.comments: list[tuple[str, int, str]] = []

    def fetch_pr_snapshot(self, repo: str, pr_number: int) -> PRSnapshot:
        return self._seq.pop(0) if len(self._seq) > 1 else self._seq[0]

    def find_open_prs_by_head(self, repo: str, head_ref: str) -> Sequence[PRSnapshot]:
        return ()

    def compare_commits(self, repo: str, base_oid: str, head_oid: str) -> Sequence[ChangedFile]:
        return ()

    def post_comment(self, repo: str, pr_number: int, body: str) -> None:
        self.comments.append((repo, pr_number, body))

    def squash_merge(self, repo: str, pr_number: int, expected_head_sha: str) -> MergeOutcome:
        self.merge_calls.append((repo, pr_number, expected_head_sha))
        return self._merge


class _FakeReviewer:
    def __init__(self, verdict: ReviewerVerdict, *, id: str = "rev", evaluates_on_findings: bool = False, priority: int = 100) -> None:
        self._v = verdict
        self.id = id
        self.evaluates_on_findings = evaluates_on_findings
        self.priority = priority
        self.run_last = evaluates_on_findings
        self.counts_toward_breaker = True

    def evaluate(self, pr: PRSnapshot, context: Any) -> ReviewerVerdict:
        return self._v

    def format_rollup_bypass_marker(self, head_sha: str, slice_count: int) -> str | None:
        return None


class McpV3Tests(unittest.TestCase):
    def _preset_loader(self, app: str, name: str) -> dict[str, Any]:
        if (app, name) == ("org", "std"):
            return {"version": 3, "roles": {}}
        raise cfg_mod.ConfigError(f"unknown preset {app}/{name}")

    def test_gate_config_get_returns_effective_apps_and_roles_without_effective_gates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            cfg = cfg_mod.write_config(
                root,
                _v3_config(),
                preset_loader=self._preset_loader,
                app_manifest_loader=_manifest_loader,
            )
            closed: list[str] = []

            class _Bundle:
                forge = None
                workspace = None
                trackers = ()
                reviewers = ()
                action_resolver = None

                def collect_reviewer_health(self, _cfg: ProjectConfig) -> dict[str, Any]:
                    return {"ci": {"status": "healthy"}}

                def close(self) -> None:
                    closed.append("closed")

            ro = mcp.McpServer(
                mode="ro",
                project_root=root,
                preset_loader=self._preset_loader,
                app_manifest_loader=_manifest_loader,
                adapter_factory=lambda _c: _Bundle(),
            )
            res = ro.call_tool("gate_config_get", {})
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["resolved"])
            self.assertNotIn("effective_gates", res)
            self.assertEqual(res["version"], 3)
            self.assertEqual(res["kind"], "repo")
            self.assertEqual(res["repo"], "acme/example")
            self.assertEqual(res["default_branch"], "main")
            self.assertTrue(res["pr_gate_required"])
            self.assertEqual(res["presets"], [{"app": "org", "name": "std"}])
            self.assertEqual(res["reviewer_health"], {"ci": {"status": "healthy"}})
            self.assertEqual(len(closed), 1)
            by_id = {b["id"]: b for b in res["effective_apps"]}
            self.assertTrue(by_id["ci"]["enabled"])
            self.assertTrue(res["effective_roles"]["tracker"]["enabled"])
            self.assertEqual(res["effective_roles"]["tracker"]["apps"], ["issues"])

            # Passing docs files activates path_rules in effective_apps and effective_roles.
            docs_res = ro.call_tool("gate_config_get", {"files": ["docs/guide.md"]})
            self.assertTrue(docs_res["ok"])
            self.assertEqual(docs_res["matched_path_rules"], ["docs-only"])
            docs_by_id = {b["id"]: b for b in docs_res["effective_apps"]}
            self.assertFalse(docs_by_id["ci"]["enabled"])
            self.assertFalse(docs_by_id["issues"]["enabled"])
            self.assertFalse(docs_res["effective_roles"]["tracker"]["enabled"])
            self.assertEqual(docs_res["effective_roles"]["tracker"]["apps"], [])

            # Repo mismatch fails closed with CONFIG_ERROR.
            bad = ro.call_tool("gate_config_get", {"repo": "acme/other"})
            self.assertFalse(bad["ok"])
            self.assertEqual(bad["code"], "CONFIG_ERROR")
            self.assertIsNotNone(cfg)

    def test_gate_config_set_and_override_set_pass_manifest_loader(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()

            # Without app_manifest_loader, v3 gate_config_set fails closed.
            rw_no_mf = mcp.McpServer(mode="rw", project_root=root, preset_loader=self._preset_loader)
            fail_cfg = rw_no_mf.call_tool("gate_config_set", {"config": _v3_config()})
            self.assertFalse(fail_cfg["ok"])
            self.assertEqual(fail_cfg["code"], "CONFIG_ERROR")

            # With app_manifest_loader, gate_config_set validates manifests and writes config.
            rw = mcp.McpServer(
                mode="rw",
                project_root=root,
                preset_loader=self._preset_loader,
                app_manifest_loader=_manifest_loader,
                session_id="sess-rw",
                sensitive_keys=("lease_token",),
            )
            ok_cfg = rw.call_tool("gate_config_set", {"config": _v3_config()})
            self.assertTrue(ok_cfg["ok"], ok_cfg)
            self.assertEqual(ok_cfg["config"]["version"], 3)

            # Unknown app fails closed.
            bad_cfg = _v3_config()
            bad_cfg["apps"]["bad"] = {"app": "missing-app"}
            self.assertFalse(rw.call_tool("gate_config_set", {"config": bad_cfg})["ok"])

            # gate_override_set validates option_weakening using app_manifest_loader:
            # undeclared option classifies as weakening and fails with wildcard repo scope.
            fail_ovr = rw.call_tool(
                "gate_override_set",
                {
                    "override": {
                        "id": "ovr-bad",
                        "scope": {"repo": "*"},
                        "apps": {"ci": {"options": {"undeclared_opt": True}}},
                        "reason": "test",
                        "expires_at": _future_iso(),
                    }
                },
            )
            self.assertFalse(fail_ovr["ok"])
            self.assertEqual(fail_ovr["code"], "CONFIG_ERROR")

            # Safe tightening under manifest option_weakening ("increase") succeeds with wildcard repo scope.
            safe_ovr = rw.call_tool(
                "gate_override_set",
                {
                    "override": {
                        "id": "ovr-safe",
                        "scope": {"repo": "*"},
                        "apps": {"budget": {"options": {"max_prod_lines": 500}}},
                        "reason": "stricter",
                        "expires_at": _future_iso(),
                    }
                },
            )
            self.assertTrue(safe_ovr["ok"], safe_ovr)

            # gate_override_set without app_manifest_loader fails closed on v3 config.
            self.assertFalse(
                rw_no_mf.call_tool(
                    "gate_override_set",
                    {
                        "override": {
                            "id": "ovr-1",
                            "scope": {"pr": 7},
                            "apps": {"ci": {"options": {"require_ci": False}}},
                            "reason": "hotfix",
                            "expires_at": _future_iso(),
                        }
                    },
                )["ok"]
            )

            ok_ovr = rw.call_tool(
                "gate_override_set",
                {
                    "override": {
                        "id": "ovr-1",
                        "scope": {"repo": "acme/example"},
                        "apps": {"ci": {"options": {"require_ci": False}}},
                        "reason": "hotfix",
                        "expires_at": _future_iso(),
                    }
                },
            )
            self.assertTrue(ok_ovr["ok"], ok_ovr)
            self.assertEqual(ok_ovr["override"]["id"], "ovr-1")
            self.assertEqual(ok_ovr["override"]["apps"]["ci"]["options"], {"require_ci": False})
            self.assertRegex(ok_ovr["override"]["session_sha256"], r"^[0-9a-f]{64}$")

            # Workspace config preserves repos on gate_config_set.
            ws_root = Path(tmp) / "ws"
            ws_root.mkdir()
            ws_res = rw.call_tool(
                "gate_config_set",
                {
                    "project_root": str(ws_root),
                    "config": {
                        "version": 3,
                        "kind": "workspace",
                        "apps": {"ws": {"app": "ws-app"}},
                        "repos": {"svc/a": {"repo": "acme/a", "apps": {"forge": {"app": "forge-app"}}}},
                    },
                },
            )
            self.assertTrue(ws_res["ok"], ws_res)
            self.assertIn("svc/a", ws_res["config"]["repos"])

            # Legacy v2 config auto-translation uses injected migration_spec.
            v2_root = Path(tmp) / "v2_repo"
            v2_root.mkdir()
            spec = MigrationSpec(ci_app="check-app", size_app="budget-app", policy_app="policy-app")
            rw_v2 = mcp.McpServer(
                mode="rw",
                project_root=v2_root,
                app_manifest_loader=_manifest_loader,
                migration_spec=spec,
            )
            v2_res = rw_v2.call_tool(
                "gate_config_set",
                {
                    "config": {
                        "version": 2,
                        "kind": "repo",
                        "workspace": {"kind": "ws-app"},
                        "forge": {"kind": "forge-app", "repo": "acme/v2"},
                        "gates": {"ci_required": False, "linter_required": False, "task_required": False},
                    }
                },
            )
            self.assertTrue(v2_res["ok"], v2_res)
            self.assertEqual(v2_res["config"]["version"], 3)

    def test_gate_merge_removes_merge_policy_and_pr_gate_status_uses_two_phase(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            st = StateStore(Path(tmp) / "state")
            cfg = cfg_mod.write_config(
                root,
                {
                    "version": 3,
                    "kind": "repo",
                    "repo": "acme/example",
                    "apps": {"ws": {"app": "ws-app"}, "forge": {"app": "forge-app"}},
                },
                app_manifest_loader=_manifest_loader,
            )

            # pr_gate_status surfaces Phase 2 CIRCUIT_BREAKER preempting Phase 1 FINDINGS (read_only=True).
            class _TwoPhaseBundle:
                workspace = None
                trackers = ()
                action_resolver = None
                reviewers = (
                    _FakeReviewer(ReviewerVerdict("FINDINGS", "fix", frozenset({SHA_A, SHA_B})), id="bot"),
                    _FakeReviewer(ReviewerVerdict("CIRCUIT_BREAKER", "tripped"), id="policy", evaluates_on_findings=True),
                )

                def __init__(self, fg: Any) -> None:
                    self.forge = fg

                def close(self) -> None:
                    pass

            fg = _FakeForge(_snap())
            ro_cb = mcp.McpServer(
                mode="ro",
                project_root=root,
                config=cfg,
                state=st,
                session_id="sess-1",
                sensitive_keys=("lease_token",),
                adapter_factory=lambda _c: _TwoPhaseBundle(fg),
            )
            st_res = ro_cb.call_tool("pr_gate_status", {"pr": 7})
            self.assertFalse(st_res["ok"])
            self.assertEqual((st_res["exit_code"], st_res["status"]), (5, "CIRCUIT_BREAKER"))
            self.assertIsNone(st.find_circuit_breaker(repo="acme/example", pr=7))

            # gate_merge HEAD_DRIFTED omits merge_policy.
            rw = mcp.McpServer(mode="rw", project_root=root, config=cfg, forge=fg, state=st, session_id="sess-1")
            drift = rw.call_tool("gate_merge", {"pr": 7, "expected_head_sha": SHA_B})
            self.assertFalse(drift["ok"])
            self.assertEqual((drift["exit_code"], drift["status"]), (6, "HEAD_DRIFTED"))
            self.assertNotIn("merge_policy", drift)

            # gate_merge NEEDS_OWNER without confirm_owner omits merge_policy.
            class _OwnerBundle:
                workspace = None
                trackers = ()
                action_resolver = None
                reviewers = (_FakeReviewer(ReviewerVerdict("NEEDS_OWNER", "protected", owner_causes=("protected_paths",))),)

                def __init__(self, f: Any) -> None:
                    self.forge = f

                def close(self) -> None:
                    pass

            rw_own = mcp.McpServer(
                mode="rw",
                project_root=root,
                config=cfg,
                state=st,
                session_id="sess-1",
                adapter_factory=lambda _c: _OwnerBundle(fg),
            )
            blk = rw_own.call_tool("gate_merge", {"pr": 7, "expected_head_sha": SHA_A})
            self.assertFalse(blk["ok"])
            self.assertEqual((blk["exit_code"], blk["status"]), (5, "NEEDS_OWNER"))
            self.assertNotIn("merge_policy", blk)

            # confirm_owner=True merges cleanly and omits merge_policy.
            merged = rw_own.call_tool("gate_merge", {"pr": 7, "expected_head_sha": SHA_A, "confirm_owner": True})
            self.assertTrue(merged["ok"], merged)
            self.assertEqual((merged["exit_code"], merged["status"]), (0, "MERGED"))
            self.assertNotIn("merge_policy", merged)
            self.assertEqual(fg.merge_calls, [("acme/example", 7, SHA_A)])

            # Secret and 64-hex redaction in errors/status.
            fg_err = _FakeForge(_snap())
            fg_err.fetch_pr_snapshot = lambda _r, _p: (_ for _ in ()).throw(RuntimeError(f"lease_token=rawtok {SHA_64}"))  # type: ignore[method-assign]
            ro_red = mcp.McpServer(mode="ro", project_root=root, config=cfg, forge=fg_err, state=st, sensitive_keys=("lease_token",))
            err_res = ro_red.call_tool("pr_gate_status", {"pr": 7})
            self.assertFalse(err_res["ok"])
            self.assertNotIn("rawtok", err_res["error"])
            self.assertNotIn(SHA_64, err_res["error"])
            self.assertIn("[REDACTED]", err_res["error"])

    def test_serve_stdio_ndjson_v3_gate_config_get(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            cfg = cfg_mod.write_config(root, _v3_config(), preset_loader=self._preset_loader, app_manifest_loader=_manifest_loader)
            srv = mcp.McpServer(mode="ro", project_root=root, config=cfg)
            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "gate_config_get", "arguments": {"project_root": str(root)}}},
            ]
            nd_in = io.StringIO("".join(json.dumps(r) + "\n" for r in reqs))
            nd_out = io.StringIO()
            self.assertEqual(mcp.serve_stdio("ro", server=srv, stdin=nd_in, stdout=nd_out), 0)
            msgs = [json.loads(ln) for ln in nd_out.getvalue().splitlines() if ln.strip()]
            structured = msgs[1]["result"]["structuredContent"]
            self.assertTrue(structured["ok"])
            self.assertNotIn("effective_gates", structured)
            self.assertIn("effective_apps", structured)
            self.assertIn("effective_roles", structured)


if __name__ == "__main__":
    unittest.main()
