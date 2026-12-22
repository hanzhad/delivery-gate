"""Tests for Windows desktop archive build and publish in release.yml."""

from __future__ import annotations

from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
RELEASE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "release.yml"
DESKTOP_EXE = "delivery-gate-desktop.exe"
DESKTOP_ARCHIVE = "delivery-gate-desktop-windows-amd64.zip"
DESKTOP_ASSET_PATH = f"release-assets/{DESKTOP_ARCHIVE}"


def _parse_job_blocks(workflow_text: str) -> dict[str, str]:
    """Return top-level job blocks under `jobs:` keyed by job name."""
    match = re.search(r"(?m)^jobs:\s*$", workflow_text)
    if not match:
        return {}
    body = workflow_text[match.end() :]
    headers = list(re.finditer(r"(?m)^  ([a-z0-9-]+):\s*$", body))
    blocks: dict[str, str] = {}
    for index, header in enumerate(headers):
        start = header.start()
        end = headers[index + 1].start() if index + 1 < len(headers) else len(body)
        blocks[header.group(1)] = body[start:end]
    return blocks


def _extract_step_block(job_block: str, step_name: str) -> str:
    """Return the YAML block for a named step inside a job."""
    pattern = rf"(?m)^      - name:\s*{re.escape(step_name)}\s*$"
    match = re.search(pattern, job_block)
    if not match:
        return ""
    rest = job_block[match.start() :]
    next_step = re.search(r"(?m)^      - (?:name|uses|run):", rest[1:])
    if not next_step:
        return rest
    return rest[: next_step.start() + 1]


class ReleaseDesktopWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workflow_text = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        self.jobs = _parse_job_blocks(self.workflow_text)

    def test_build_job_cross_compiles_desktop_windows_amd64_and_archives_zip(self) -> None:
        build_job = self.jobs["build"]
        upload_step = _extract_step_block(build_job, "Upload release artifacts")
        build_steps = build_job.replace(upload_step, "") if upload_step else build_job

        self.assertRegex(
            build_steps,
            r"\bdesktop\b",
            "build job must compile the desktop/ module",
        )
        self.assertRegex(
            build_steps,
            r"CGO_ENABLED=0[^\n]*GOOS=windows[^\n]*GOARCH=amd64[^\n]*go build[^\n]*delivery-gate-desktop\.exe",
            "build job must cross-compile desktop/ for windows/amd64 with CGO_ENABLED=0 into delivery-gate-desktop.exe",
        )
        self.assertRegex(
            build_steps,
            r"-H[=\s]+windowsgui",
            "build job must link delivery-gate-desktop.exe with -H windowsgui",
        )
        self.assertRegex(
            build_steps,
            r"zip[^\n]*delivery-gate-desktop-windows-amd64\.zip[^\n]*delivery-gate-desktop\.exe",
            "build job must archive delivery-gate-desktop.exe into release-assets/delivery-gate-desktop-windows-amd64.zip",
        )

    def test_build_job_passes_wails_desktop_production_build_tags(self) -> None:
        build_job = self.jobs["build"]
        upload_step = _extract_step_block(build_job, "Upload release artifacts")
        build_steps = build_job.replace(upload_step, "") if upload_step else build_job

        desktop_build = re.search(
            r"[^\n]*go build[^\n]*delivery-gate-desktop\.exe[^\n]*",
            build_steps,
        )
        self.assertIsNotNone(
            desktop_build,
            "build job must contain a go build command for delivery-gate-desktop.exe",
        )
        assert desktop_build is not None
        self.assertRegex(
            desktop_build.group(0),
            r"""-tags(?:=|\s+)(?:["'])?desktop,production(?:["'])?(?=\s|$)""",
            "desktop go build command must pass -tags desktop,production for Wails v2",
        )

    def test_build_job_includes_desktop_zip_in_sha256sums_generation(self) -> None:
        build_job = self.jobs["build"]
        sha_match = re.search(r"(?s)sha256sum\b.*?>\s*SHA256SUMS\.txt", build_job)
        self.assertIsNotNone(sha_match, "build job must generate SHA256SUMS.txt with sha256sum")
        assert sha_match is not None
        self.assertIn(
            DESKTOP_ARCHIVE,
            sha_match.group(0),
            "SHA256SUMS.txt generation must include delivery-gate-desktop-windows-amd64.zip",
        )

    def test_build_job_uploads_desktop_zip_release_artifact(self) -> None:
        upload_step = _extract_step_block(self.jobs["build"], "Upload release artifacts")
        self.assertTrue(upload_step, "build job must define an Upload release artifacts step")
        self.assertIn("actions/upload-artifact@v4", upload_step)
        self.assertIn(
            DESKTOP_ASSET_PATH,
            upload_step,
            "Upload release artifacts step must include release-assets/delivery-gate-desktop-windows-amd64.zip",
        )

    def test_smoke_windows_verifies_desktop_zip_sha256(self) -> None:
        smoke_windows = self.jobs["smoke-windows"]
        self.assertIn("SHA256SUMS.txt", smoke_windows)
        self.assertIn("Get-FileHash", smoke_windows)
        self.assertIn("SHA256", smoke_windows)
        self.assertIn(
            DESKTOP_ARCHIVE,
            smoke_windows,
            "smoke-windows must verify SHA256 for delivery-gate-desktop-windows-amd64.zip",
        )

    def test_publish_job_includes_desktop_zip_in_github_release(self) -> None:
        publish_step = _extract_step_block(self.jobs["publish"], "Publish GitHub Release")
        self.assertTrue(publish_step, "publish job must define a Publish GitHub Release step")
        self.assertIn("softprops/action-gh-release@v2", publish_step)
        self.assertIn(
            DESKTOP_ASSET_PATH,
            publish_step,
            "Publish GitHub Release step must include release-assets/delivery-gate-desktop-windows-amd64.zip",
        )


if __name__ == "__main__":
    unittest.main()
