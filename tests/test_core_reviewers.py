"""Unit tests for pure built-in core.reviewers."""

from __future__ import annotations

import unittest
from pathlib import Path

from core import models as M
from core.ports import ReviewerPort
from core.reviewers import CheckRunReviewer, HumanApprovalReviewer

HEAD = "a" * 40
PREV = "b" * 40


def _ctx(*, allow_commit_status: bool = False) -> M.ReviewEvalContext:
    cfg = M.ProjectConfig(
        version=1,
        kind="repo",
        project_root=Path("/tmp/repo"),
        workspace=M.WorkspaceConfig("local-worktree"),
        forge=M.ForgeConfig("github", "acme/example", "main"),
        gates=M.GatePolicy(allow_commit_status=allow_commit_status),
    )
    return M.ReviewEvalContext("acme/example", 1, HEAD, False, False, cfg)


def _pr(
    *,
    author: str = "alice",
    checks: tuple[M.CheckResult, ...] = (),
    reviews: tuple[M.ReviewRecord, ...] = (),
) -> M.PRSnapshot:
    return M.PRSnapshot(
        repo="acme/example",
        number=1,
        state="OPEN",
        is_draft=False,
        mergeable="MERGEABLE",
        head_ref="feat/x",
        head_sha=HEAD,
        base_ref="main",
        base_sha=PREV,
        title="t",
        body="",
        author=author,
        checks=checks,
        reviews=reviews,
    )


class CoreReviewersTests(unittest.TestCase):
    def test_check_run_reviewer_behavior(self) -> None:
        self.assertIsInstance(CheckRunReviewer(), ReviewerPort)
        self.assertEqual(CheckRunReviewer(M.ReviewerConfig("check-run", {})).evaluate(_pr(), _ctx()).status, "ERROR")
        rev = CheckRunReviewer(M.ReviewerConfig("check-run", {"names": ["Lint", "lint"], "name": "Unit"}))
        self.assertIsNone(rev.format_rollup_bypass_marker(HEAD, 2))
        self.assertEqual(
            rev.evaluate(
                _pr(checks=(M.CheckResult("lint", "completed", "success"), M.CheckResult("Unit", "completed", "success", is_commit_status=True))),
                _ctx(allow_commit_status=False),
            ).status,
            "WAIT",
        )
        self.assertEqual(
            rev.evaluate(
                _pr(checks=(M.CheckResult("lint", "completed", "success"), M.CheckResult("Unit", "completed", "success", is_commit_status=True))),
                _ctx(allow_commit_status=True),
            ).status,
            "CLEAN",
        )
        self.assertEqual(
            rev.evaluate(
                _pr(checks=(M.CheckResult("lint", "completed", "failure"), M.CheckResult("Unit", "completed", "success"))),
                _ctx(),
            ).status,
            "FINDINGS",
        )

    def test_human_approval_default_has_no_hardcoded_body_markers(self) -> None:
        rev_default = HumanApprovalReviewer(M.ReviewerConfig("human-approval", {"min_approvals": 1}))
        self.assertIsInstance(rev_default, ReviewerPort)
        self.assertIsNone(rev_default.format_rollup_bypass_marker(HEAD, 2))
        pr_body = _pr(
            author="alice",
            reviews=(M.ReviewRecord("bob", "APPROVED", HEAD, body="Automated review. Not an approval."),),
        )
        self.assertEqual(rev_default.evaluate(pr_body, _ctx()).status, "CLEAN")

        rev_marked = HumanApprovalReviewer(
            M.ReviewerConfig(
                "human-approval",
                {"min_approvals": 1, "exclude_body_markers": ["Automated review. Not an approval.", "<!-- bot-marker:"]},
            )
        )
        pr_excl = _pr(
            author="alice",
            reviews=(
                M.ReviewRecord("bob", "APPROVED", HEAD, body="Automated review. Not an approval."),
                M.ReviewRecord("carol", "APPROVED", HEAD, body="<!-- bot-marker: clean -->"),
            ),
        )
        self.assertEqual(rev_marked.evaluate(pr_excl, _ctx()).status, "NEEDS_OWNER")

        pr_ok = _pr(
            author="alice",
            reviews=(
                M.ReviewRecord("bob", "APPROVED", HEAD, body="Automated review. Not an approval."),
                M.ReviewRecord("dave", "APPROVED", HEAD, body="LGTM"),
            ),
        )
        self.assertEqual(rev_marked.evaluate(pr_ok, _ctx()).status, "CLEAN")
