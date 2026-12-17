"""Tests for local read-only catalog browser server, UI, and CLI wiring."""
from __future__ import annotations

import contextlib
import http.client
import io
import io
import json
import os
import re
import subprocess
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from runtime import catalog_server, catalog_ui, cli, marketplace as mkt


def _jb(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True).encode("utf-8")


class _FakeResp:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload

    def read(self) -> bytes:
        return self._payload

    def __enter__(self) -> "_FakeResp":
        return self

    def __exit__(self, *_args: object) -> None:
        return None


def _official_fixture() -> tuple[dict[str, bytes], list[str], str]:
    base = "https://example.test/official/"
    idx_url = base + "index.json"
    requested: list[str] = []
    idx = _jb({
        "schema": 1,
        "apps": {
            "agent-devcontainers-orchestrator": {
                "version": "1.2.0",
                "provides": ["workspace", "guard"],
                "summary": "Isolated devcontainer slot workspace",
                "tags": ["docker", "workspace"],
                "prerequisites": ["docker"],
                "readme": "apps/agent-devcontainers-orchestrator/README.md",
            },
            "github": {
                "version": "1.1.0",
                "provides": ["forge", "guard"],
                "summary": "GitHub forge and guard",
                "tags": ["git", "forge"],
            },
            "github-issues": {
                "version": "1.0.0",
                "provides": ["tracker"],
                "summary": "GitHub Issues tracker",
                "tags": ["git", "tracker"],
            },
            "claude-code": {
                "version": "1.0.0",
                "provides": ["harness"],
                "summary": "Claude Code harness",
                "tags": ["ide", "harness"],
            },
            "cursor": {
                "version": "1.0.0",
                "provides": ["harness"],
                "summary": "Cursor harness",
                "tags": ["ide", "harness"],
            },
            "diff-budget": {
                "version": "1.0.0",
                "provides": ["reviewer", "hooks"],
                "summary": "Diff budget reviewer",
                "tags": ["size"],
            },
            "pr-policy": {
                "version": "1.0.0",
                "provides": ["reviewer", "hooks"],
                "summary": "PR merge policy reviewer",
                "tags": ["policy"],
            },
            "check-run": {
                "version": "1.0.0",
                "provides": ["reviewer"],
                "summary": "Check-run CI reviewer",
                "tags": ["ci"],
            },
            "bad-readme": {
                "version": "0.1.0",
                "provides": ["hooks"],
                "summary": "Item with traversal readme",
                "readme": "../../etc/passwd",
            },
        },
        "presets": {
            "python-std": {
                "version": "1.0.0",
                "summary": "Standard Python delivery gates",
                "tags": ["python", "ci"],
                "requires_apps": ["agent-devcontainers-orchestrator"],
            },
        },
    })
    routes = {
        idx_url: idx,
        base + "apps/agent-devcontainers-orchestrator/README.md": b"# Agent Devcontainers Orchestrator\n\nUse `delivery-gate` safely.\n",
        base + "presets/python-std/README.md": b"# Python Standard\n\nPreset docs.\n",
    }
    return routes, requested, idx_url


def _http_for(routes: dict[str, bytes], requested: list[str]):
    def _get(req, timeout: float = 30.0):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        requested.append(url)
        if url not in routes:
            raise RuntimeError(f"404 {url}")
        return _FakeResp(routes[url])
    return _get


def _tar_bytes(rel: str, content: bytes) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        ti = tarfile.TarInfo(rel)
        ti.size = len(content)
        tf.addfile(ti, io.BytesIO(content))
    return buf.getvalue()


def _private_runner(*, fail: bool = False) -> tuple[object, list[str]]:
    fetched: list[str] = []
    priv_idx = _jb({
        "schema": 1,
        "apps": {
            "corp-guard": {
                "version": "0.5.0",
                "provides": ["action"],
                "summary": "Corporate policy guard",
                "tags": ["security", "corp"],
            },
        },
        "presets": {
            "corp-py": {
                "version": "2.0.0",
                "summary": "Corporate Python preset",
                "tags": ["python", "corp"],
                "requires_apps": ["corp-guard"],
            },
        },
    })
    files = {
        "index.json": priv_idx,
        "apps/corp-guard/README.md": b"# Corp Guard\n\nPrivate docs.\n",
        "presets/corp-py/README.md": b"# Corp Python\n\nPrivate preset.\n",
    }

    def _runner(cmd, **_kwargs):
        if fail:
            return subprocess.CompletedProcess(cmd, 1, "", "git fetch failed")
        if cmd[:2] == ["git", "archive"]:
            rel = cmd[-1]
            fetched.append(rel)
            if rel in files:
                return subprocess.CompletedProcess(cmd, 0, _tar_bytes(rel, files[rel]).decode("latin-1"), "")
        return subprocess.CompletedProcess(cmd, 1, "", "not found")

    return _runner, fetched


def _req(port: int, method: str, path: str) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path)
        resp = conn.getresponse()
        body = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, body
    finally:
        conn.close()


class CatalogUiTests(unittest.TestCase):
    def test_ui_is_self_contained_with_zero_external_urls_and_copy_only_controls(self) -> None:
        html = catalog_ui.render_catalog_html()
        self.assertIn("<!doctype html>", html.lower())
        self.assertIsNone(re.search(r'(?:src|href)\s*=\s*["\']https?://', html, re.IGNORECASE))
        self.assertNotIn("cdn.", html.lower())
        self.assertNotIn("unpkg.com", html.lower())
        self.assertNotIn("jsdelivr.net", html.lower())
        self.assertIn('id="search"', html)
        self.assertIn('id="kind"', html)
        self.assertIn('id="source"', html)
        self.assertIn('id="tags"', html)
        self.assertIn('id="grid"', html)
        self.assertIn('id="detail"', html)
        self.assertIn("Copy install", html)
        self.assertIn("function esc(", html)
        self.assertIn("/^https?:\\/\\//i.test(", html)
        self.assertNotIn('method: "POST"', html)


class CatalogServerTests(unittest.TestCase):
    def test_server_binds_loopback_merges_sources_lazy_readmes_and_rejects_writes(self) -> None:
        routes, requested, idx_url = _official_fixture()
        runner, git_fetched = _private_runner()
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            mkt.source_add(home, "https://git.example.com/acme/corp-apps", name="corp-src")
            srv = catalog_server.create_catalog_server(
                home,
                port=0,
                official_index_url=idx_url,
                http_get=_http_for(routes, requested),
                runner=runner,
            )
            host, port = srv.server_address[:2]
            self.assertEqual(host, "127.0.0.1")
            self.assertGreater(port, 0)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                # GET / serves self-contained HTML with CSP
                st, hdrs, body = _req(port, "GET", "/")
                self.assertEqual(st, 200)
                self.assertIn("text/html", hdrs["content-type"])
                self.assertIn("content-security-policy", hdrs)
                self.assertIn(b"Delivery Gate Catalog", body)

                # Non-GET methods return 405 with Allow: GET
                for method in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"):
                    st_m, hdrs_m, _ = _req(port, method, "/api/catalog")
                    self.assertEqual(st_m, 405, f"expected 405 for {method}")
                    self.assertEqual(hdrs_m.get("allow"), "GET")

                # Unknown GET route returns 404
                st_u, _, _ = _req(port, "GET", "/api/install")
                self.assertEqual(st_u, 404)

                # GET /api/catalog merges official + private without fetching READMEs
                st_c, _, body_c = _req(port, "GET", "/api/catalog")
                self.assertEqual(st_c, 200)
                data = json.loads(body_c.decode("utf-8"))
                self.assertTrue(data["ok"])
                self.assertEqual(data["errors"], [])
                names = {(it["source"], it["item_type"], it["name"]) for it in data["items"]}
                self.assertIn(("official", "app", "agent-devcontainers-orchestrator"), names)
                self.assertIn(("official", "app", "github"), names)
                self.assertIn(("official", "app", "github-issues"), names)
                self.assertIn(("official", "app", "claude-code"), names)
                self.assertIn(("official", "app", "cursor"), names)
                self.assertIn(("official", "app", "diff-budget"), names)
                self.assertIn(("official", "app", "pr-policy"), names)
                self.assertIn(("official", "app", "check-run"), names)
                self.assertIn(("official", "preset", "python-std"), names)
                self.assertIn(("corp-src", "app", "corp-guard"), names)
                self.assertIn(("corp-src", "preset", "corp-py"), names)
                self.assertEqual(requested, [idx_url])
                self.assertEqual(git_fetched, ["index.json"])

                # GET /api/readme validates inputs and blocks traversal
                for bad_qs in (
                    "source=official&item_type=invalid&name=agent-devcontainers-orchestrator",
                    "source=../etc&item_type=app&name=agent-devcontainers-orchestrator",
                    "source=official&item_type=app&name=../secret",
                    "source=official&item_type=app&name=a/b",
                    "source=&item_type=app&name=agent-devcontainers-orchestrator",
                ):
                    st_b, _, _ = _req(port, "GET", f"/api/readme?{bad_qs}")
                    self.assertEqual(st_b, 400, bad_qs)

                # Unsafe readme path declared in catalog index returns 400
                st_tr, _, _ = _req(port, "GET", "/api/readme?source=official&item_type=app&name=bad-readme")
                self.assertEqual(st_tr, 400)

                # Unknown item returns 404
                st_nf, _, _ = _req(port, "GET", "/api/readme?source=official&item_type=app&name=no-such-app")
                self.assertEqual(st_nf, 404)

                # Valid official README loads lazily
                st_r1, _, body_r1 = _req(port, "GET", "/api/readme?source=official&item_type=app&name=agent-devcontainers-orchestrator")
                self.assertEqual(st_r1, 200)
                r1 = json.loads(body_r1.decode("utf-8"))
                self.assertTrue(r1["ok"])
                self.assertIn("# Agent Devcontainers Orchestrator", r1["readme_markdown"])
                self.assertEqual(r1["install_command"], "delivery-gate app install agent-devcontainers-orchestrator")

                # Valid private README loads lazily
                st_r2, _, body_r2 = _req(port, "GET", "/api/readme?source=corp-src&item_type=preset&name=corp-py")
                self.assertEqual(st_r2, 200)
                r2 = json.loads(body_r2.decode("utf-8"))
                self.assertIn("Private preset.", r2["readme_markdown"])
                self.assertEqual(r2["install_command"], "delivery-gate init --preset corp-src/corp-py")
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=3)

    def test_partial_source_error_does_not_crash_surviving_sources(self) -> None:
        routes, requested, idx_url = _official_fixture()
        failing_runner, _ = _private_runner(fail=True)
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            mkt.source_add(home, "https://git.example.com/acme/broken-apps", name="broken-src")
            srv = catalog_server.create_catalog_server(
                home,
                port=0,
                official_index_url=idx_url,
                http_get=_http_for(routes, requested),
                runner=failing_runner,
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                st, _, body = _req(port, "GET", "/api/catalog")
                self.assertEqual(st, 200)
                data = json.loads(body.decode("utf-8"))
                self.assertTrue(data["ok"])
                self.assertTrue(any(it["source"] == "official" for it in data["items"]))
                self.assertEqual(len(data["errors"]), 1)
                self.assertEqual(data["errors"][0]["source"], "broken-src")
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=3)

    def test_serve_catalog_opens_browser_unless_no_open(self) -> None:
        routes, requested, idx_url = _official_fixture()
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            opened_urls: list[str] = []

            def _stop_immediately(_url: str, srv) -> None:
                threading.Timer(0.01, srv.shutdown).start()

            info1 = catalog_server.serve_catalog(
                home,
                port=0,
                no_open=False,
                official_index_url=idx_url,
                http_get=_http_for(routes, requested),
                open_browser=lambda u: (opened_urls.append(u) or True),
                on_ready=_stop_immediately,
            )
            self.assertTrue(info1["opened"])
            self.assertEqual(len(opened_urls), 1)
            self.assertTrue(opened_urls[0].startswith("http://127.0.0.1:"))

            opened_urls.clear()
            info2 = catalog_server.serve_catalog(
                home,
                port=0,
                no_open=True,
                official_index_url=idx_url,
                http_get=_http_for(routes, requested),
                open_browser=lambda u: (opened_urls.append(u) or True),
                on_ready=_stop_immediately,
            )
            self.assertFalse(info2["opened"])
            self.assertEqual(opened_urls, [])


class CatalogBrowseCliTests(unittest.TestCase):
    def _run_cli(self, argv: list[str], env_patch: dict[str, str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env_patch, clear=False):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_cli_catalog_browse_passes_flags_and_returns_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            env_patch = {"DELIVERY_GATE_HOME": str(home)}
            fake_info = {"url": "http://127.0.0.1:43210/", "host": "127.0.0.1", "port": 43210, "opened": False}
            with mock.patch("runtime.catalog_server.serve_catalog", return_value=fake_info) as mocked:
                rc, out, err = self._run_cli(
                    ["catalog", "browse", "--source", "official", "--port", "0", "--no-open", "--offline", "--json"],
                    env_patch,
                )
            self.assertEqual(rc, 0, err)
            data = json.loads(out)
            self.assertTrue(data["ok"])
            self.assertEqual(data["url"], "http://127.0.0.1:43210/")
            mocked.assert_called_once()
            _, kw = mocked.call_args
            self.assertEqual(kw["source_name"], "official")
            self.assertEqual(kw["port"], 0)
            self.assertTrue(kw["no_open"])
            self.assertTrue(kw["offline"])


if __name__ == "__main__":
    unittest.main()
