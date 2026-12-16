"""Local read-only HTTP server for browsing delivery-gate catalog registries."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import PurePosixPath
import re
import sys
import threading
from typing import Any
from urllib.parse import parse_qs, urlparse
import webbrowser

from runtime import catalog, catalog_ui, marketplace as mkt

BIND_HOST = "127.0.0.1"
_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
    "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


def _safe_id(val: str) -> bool:
    """Return True when a source or item identifier is traversal-free."""
    return bool(val and ".." not in val and "/" not in val and "\\" not in val and "\x00" not in val and _SAFE_ID.match(val))


def _safe_rel(path: str) -> bool:
    """Return True when a README path is a clean relative POSIX path."""
    if not path or "\x00" in path or "\\" in path or path.startswith("/"):
        return False
    parts = PurePosixPath(path).parts
    return bool(parts) and all(p not in ("", ".", "..") for p in parts)


class _CatalogState:
    """Thread-safe cache of merged catalog items and source definitions."""

    def __init__(self, env: Any, *, source_name: str | None = None, offline: bool = False,
                 official_index_url: str | None = None, http_get: Any = None, runner: Any = None) -> None:
        self._env, self._source_name, self._offline = env, source_name, offline
        self._official_index_url, self._http_get, self._runner = official_index_url, http_get, runner
        self._lock = threading.Lock()
        self._payload: dict[str, Any] | None = None
        self._index: dict[tuple[str, str, str], tuple[dict[str, Any] | None, dict[str, Any]]] = {}

    def _net(self) -> Any:
        return mkt._N(self._offline, self._official_index_url, self._http_get, self._runner)

    def load_catalog(self, *, refresh: bool = False) -> dict[str, Any]:
        """Merge official and connected sources, isolating per-source errors."""
        with self._lock:
            if self._payload is not None and not refresh:
                return self._payload
        net = self._net()
        sources = catalog._resolve_sources(mkt._home(self._env), self._source_name)
        items: list[dict[str, Any]] = []
        src_meta: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        index: dict[tuple[str, str, str], tuple[dict[str, Any] | None, dict[str, Any]]] = {}

        for src_label, src_obj in sources:
            try:
                idx = mkt._li(src_obj, net)
            except Exception as exc:  # noqa: BLE001
                errors.append({"source": src_label, "code": str(getattr(exc, "code", "ERROR")), "error": str(exc)})
                src_meta.append({"name": src_label, "status": "error", "error": str(exc)})
                continue
            count = 0
            for itype, section in (("app", "apps"), ("preset", "presets")):
                entries = idx.get(section) or {}
                if not isinstance(entries, Mapping):
                    continue
                for name, meta in sorted(entries.items()):
                    if not isinstance(meta, Mapping):
                        continue
                    item = catalog._build_item(itype, src_label, str(name), meta)
                    items.append(item)
                    index[(src_label, itype, item["name"])] = (src_obj, item)
                    count += 1
            src_meta.append({"name": src_label, "status": "ok", "count": count})

        payload = {"ok": True, "items": items, "sources": src_meta, "errors": errors, "count": len(items)}
        with self._lock:
            self._payload, self._index = payload, index
        return payload

    def load_readme(self, source: str, item_type: str, name: str) -> tuple[int, dict[str, Any]]:
        """Validate catalog coordinates and load README.md on demand."""
        if item_type not in ("app", "preset"):
            return HTTPStatus.BAD_REQUEST, {"ok": False, "code": "INVALID_ARGUMENT", "error": "item_type must be app or preset"}
        if not _safe_id(source) or not _safe_id(name):
            return HTTPStatus.BAD_REQUEST, {"ok": False, "code": "INVALID_ARGUMENT", "error": "invalid source or item name"}
        with self._lock:
            needs_load = self._payload is None
        if needs_load:
            self.load_catalog(refresh=False)
        with self._lock:
            entry = self._index.get((source, item_type, name))
        if entry is None:
            return HTTPStatus.NOT_FOUND, {"ok": False, "code": "NOT_FOUND", "error": f"catalog item not found: {source}/{name}"}
        src_obj, item = entry
        readme_path = str(item.get("readme") or "")
        if not _safe_rel(readme_path):
            return HTTPStatus.BAD_REQUEST, {"ok": False, "code": "INVALID_ARGUMENT", "error": "unsafe readme path"}
        try:
            raw = mkt._fr(src_obj, readme_path, self._net())
        except mkt.MarketplaceError as exc:
            st = HTTPStatus.NOT_FOUND if exc.code == "NOT_FOUND" else HTTPStatus.BAD_GATEWAY
            return st, {"ok": False, "code": exc.code, "error": str(exc)}
        return HTTPStatus.OK, {
            "ok": True, "source": source, "item_type": item_type, "name": name,
            "readme": readme_path, "readme_markdown": raw.decode("utf-8", errors="replace"),
            "install_command": item["install_command"],
        }


class _CatalogHTTPServer(ThreadingHTTPServer):
    """Threading HTTP server carrying shared read-only catalog state."""

    allow_reuse_address = True

    def __init__(self, addr: tuple[str, int], handler: type[BaseHTTPRequestHandler], state: _CatalogState) -> None:
        self.catalog_state = state
        super().__init__(addr, handler)


class _CatalogHandler(BaseHTTPRequestHandler):
    """Read-only HTTP request handler for the local catalog browser."""

    server: _CatalogHTTPServer

    def log_message(self, _fmt: str, *_args: Any) -> None:
        return None

    def _send(self, status: int, body: bytes, ctype: str, extra: Mapping[str, str] | None = None) -> None:
        self.send_response(int(status))
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload: Mapping[str, Any], extra: Mapping[str, str] | None = None) -> None:
        self._send(status, json.dumps(payload, sort_keys=True).encode("utf-8"), "application/json; charset=utf-8", extra)

    def _reject(self) -> None:
        self._json(HTTPStatus.METHOD_NOT_ALLOWED, {"ok": False, "code": "METHOD_NOT_ALLOWED", "error": "GET only"}, {"Allow": "GET"})

    do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = do_TRACE = _reject

    def do_GET(self) -> None:
        p = urlparse(self.path)
        if p.path == "/":
            self._send(HTTPStatus.OK, catalog_ui.render_catalog_html().encode("utf-8"), "text/html; charset=utf-8", {"Content-Security-Policy": _CSP})
            return
        if p.path == "/api/catalog":
            qs = parse_qs(p.query, keep_blank_values=False)
            self._json(HTTPStatus.OK, self.server.catalog_state.load_catalog(refresh=qs.get("refresh", [""])[0] in ("1", "true", "yes")))
            return
        if p.path == "/api/readme":
            qs = parse_qs(p.query, keep_blank_values=True)
            st, pay = self.server.catalog_state.load_readme(
                qs.get("source", [""])[0].strip(), qs.get("item_type", [""])[0].strip(), qs.get("name", [""])[0].strip()
            )
            self._json(st, pay)
            return
        self._json(HTTPStatus.NOT_FOUND, {"ok": False, "code": "NOT_FOUND", "error": "not found"})


def create_catalog_server(
    env: Any, *, source_name: str | None = None, port: int = 0, offline: bool = False,
    official_index_url: str | None = None, http_get: Any = None, runner: Any = None,
) -> _CatalogHTTPServer:
    """Create a read-only catalog HTTP server bound strictly to 127.0.0.1."""
    if not isinstance(port, int) or port < 0 or port > 65535:
        raise ValueError(f"invalid port: {port}")
    catalog._resolve_sources(mkt._home(env), source_name)
    state = _CatalogState(env, source_name=source_name, offline=offline, official_index_url=official_index_url, http_get=http_get, runner=runner)
    return _CatalogHTTPServer((BIND_HOST, port), _CatalogHandler, state)


def serve_catalog(
    env: Any, *, source_name: str | None = None, port: int = 0, no_open: bool = False, offline: bool = False,
    official_index_url: str | None = None, http_get: Any = None, runner: Any = None,
    open_browser: Callable[[str], Any] | None = None, on_ready: Callable[[str, _CatalogHTTPServer], None] | None = None,
) -> dict[str, Any]:
    """Start the local catalog UI server on 127.0.0.1 and serve until interrupted."""
    server = create_catalog_server(
        env, source_name=source_name, port=port, offline=offline,
        official_index_url=official_index_url, http_get=http_get, runner=runner,
    )
    host, bound_port = server.server_address[:2]
    url = f"http://{host}:{bound_port}/"
    opened = False
    try:
        print(f"Serving catalog UI at {url} (Ctrl-C to stop)", file=sys.stderr, flush=True)
        if not no_open:
            opened = bool((open_browser or webbrowser.open)(url))
        if on_ready is not None:
            on_ready(url, server)
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return {"url": url, "host": host, "port": bound_port, "opened": opened}
