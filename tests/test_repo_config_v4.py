"""Verify repository config uses schema version 4 and AGENTS.md verification commands are current."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
REPO_CONFIG = REPO_ROOT / ".delivery-gate" / "config.json"
AGENTS_MD = REPO_ROOT / "AGENTS.md"


class TestRepoConfigV4(unittest.TestCase):
    """Validate .delivery-gate/config.json v4 schema and AGENTS.md verification commands."""

    def test_repo_config_uses_v4_without_pr_gate_required(self) -> None:
        self.assertTrue(
            REPO_CONFIG.is_file(),
            f"Missing repository config: {REPO_CONFIG}",
        )
        raw = REPO_CONFIG.read_text(encoding="utf-8")
        data = json.loads(raw)
        self.assertIsInstance(data, dict)
        self.assertEqual(data.get("version"), 4)
        self.assertNotIn("pr_gate_required", data)
        self.assertNotIn("pr_gate_required", raw)

    def test_agents_md_verification_commands_updated(self) -> None:
        self.assertTrue(
            AGENTS_MD.is_file(),
            f"Missing documentation file: {AGENTS_MD}",
        )
        text = AGENTS_MD.read_text(encoding="utf-8")
        self.assertNotIn("bin/pr-gate", text)
        self.assertNotIn("./bin/delivery-gate diff-check", text)
        self.assertIn("delivery-gate app run diff-budget", text)

    def test_repo_config_uses_strict_preset_name(self) -> None:
        data = json.loads(REPO_CONFIG.read_text(encoding="utf-8"))
        presets = data.get("presets", [])
        names = {(p.get("app"), p.get("name")) for p in presets if isinstance(p, dict)}
        self.assertIn(("delivery-gate-personal-presets", "strict"), names)
        self.assertNotIn(("delivery-gate-personal-presets", "preset-strict"), names)


if __name__ == "__main__":
    unittest.main()
