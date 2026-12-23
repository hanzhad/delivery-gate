"""Verify tracked devcontainer configuration provides Go 1.24, Python 3, and shellcheck."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEVCONTAINER_DIR = REPO_ROOT / ".devcontainer"
DEVCONTAINER_JSON = DEVCONTAINER_DIR / "devcontainer.json"
DOCKERFILE = DEVCONTAINER_DIR / "Dockerfile"
GITIGNORE = REPO_ROOT / ".gitignore"

REQUIRED_ALLOWED_HOSTS = (
    "proxy.golang.org",
    "sum.golang.org",
    "deb.debian.org",
    "security.debian.org",
)

REQUIRED_APT_PACKAGES = (
    "ca-certificates",
    "curl",
    "git",
    "jq",
    "python3",
    "python-is-python3",
    "shellcheck",
)


class TestDevcontainerConfig(unittest.TestCase):
    """Validate .devcontainer/devcontainer.json, Dockerfile, and .gitignore rules."""

    def test_devcontainer_json_schema_and_allowed_hosts(self) -> None:
        self.assertTrue(
            DEVCONTAINER_JSON.is_file(),
            f"Missing devcontainer config: {DEVCONTAINER_JSON}",
        )
        data = json.loads(DEVCONTAINER_JSON.read_text(encoding="utf-8"))
        self.assertIsInstance(data, dict)

        build = data.get("build")
        self.assertIsInstance(build, dict)
        self.assertEqual(build.get("dockerfile"), "Dockerfile")

        customizations = data.get("customizations")
        self.assertIsInstance(customizations, dict)
        agent_dc = customizations.get("agentDevcontainer")
        self.assertIsInstance(agent_dc, dict)
        allowed_hosts = agent_dc.get("allowedHosts")
        self.assertIsInstance(allowed_hosts, list)
        for host in REQUIRED_ALLOWED_HOSTS:
            self.assertIn(host, allowed_hosts)

    def test_dockerfile_base_image_packages_and_workdir(self) -> None:
        self.assertTrue(
            DOCKERFILE.is_file(),
            f"Missing devcontainer Dockerfile: {DOCKERFILE}",
        )
        content = DOCKERFILE.read_text(encoding="utf-8")
        self.assertIn("FROM golang:1.24-bookworm", content)
        self.assertIn("WORKDIR /workspaces/delivery-gate", content)
        for package in REQUIRED_APT_PACKAGES:
            self.assertRegex(
                content,
                rf"(?<![\w-]){re.escape(package)}(?![\w-])",
            )

    def test_gitignore_ignores_runtime_dir_not_whole_devcontainer(self) -> None:
        self.assertTrue(
            GITIGNORE.is_file(),
            f"Missing .gitignore: {GITIGNORE}",
        )
        lines = [
            line.strip()
            for line in GITIGNORE.read_text(encoding="utf-8").splitlines()
        ]
        self.assertIn(".devcontainer/agent-devcontainer/", lines)
        self.assertNotIn(".devcontainer/", lines)


if __name__ == "__main__":
    unittest.main()
