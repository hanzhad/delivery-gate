"""Shared fake stdio app helpers for delivery-gate test suites."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from runtime import marketplace as mkt, trust


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _jb(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True).encode("utf-8")


FAKE_APP_PY = r"""import json, os, sys
_find_n = 0
for line in sys.stdin:
  line = line.strip()
  if not line:
    continue
  req = json.loads(line)
  rid, m, p = req["id"], req["method"], req.get("params") or {}
  if m == "initialize":
    res = {"name": "__APP__", "version": "1.0.0", "provides": __PROVIDES__, "protected_path_globs": [".github/workflows/**"], "actions": {"run": {"read_only": True, "mutating": False, "description": "check"}}}
  elif m == "shutdown":
    print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": {"ok": True}}), flush=True)
    break
  elif m == "harness.install":
    res = {"ok": True, "installed": ["hooks.json"]}
  elif m == "harness.check":
    res = {"ok": True, "message": "clean"}
  elif m == "guard.eval":
    toks = [str(x).lower() for x in (p.get("tokens") or ())]
    if len(toks) >= 3 and toks[:3] == ["gh", "pr", "merge"]:
      res = {"decision": {"action": "deny", "reason": "app guard: gh pr merge forbidden"}}
    else:
      res = {"decision": None}
  elif m == "workspace.acquire":
    res = {"workspace_id": "slot-1", "kind": "dev-slots", "project_root": p["project_root"], "branch": p.get("branch", "feat/t1"), "holder": p["holder"], "state": "active", "created_at": "2026-01-01T00:00:00Z", "session_sha256": "a" * 64}
  elif m == "workspace.status":
    res = {"workspaces": [{"workspace_id": "slot-1", "kind": "dev-slots", "project_root": p["project_root"], "branch": "feat/t1", "holder": "sess-1", "state": "active", "created_at": "2026-01-01T00:00:00Z", "session_sha256": "a" * 64}]}
  elif m == "workspace.exec":
    cmd = p.get("command") or []
    out = "sha1\n" if "rev-parse" in cmd else ""
    res = {"exit_code": 0, "stdout": out, "stderr": ""}
  elif m == "workspace.fs_diff":
    res = {"diff": "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a=1\n+a=2\n"}
  elif m in ("workspace.park", "workspace.release"):
    res = {"workspace_id": p["workspace_id"], "kind": "dev-slots", "project_root": p["project_root"], "branch": "feat/t1", "holder": p["holder"], "state": "parked" if m.endswith("park") else "released", "created_at": "2026-01-01T00:00:00Z"}
  elif m == "workspace.verify_session_lease":
    res = {"valid": True}
  elif m == "forge.ensure_remote_branch":
    res = {"branch": p["branch"]}
  elif m == "forge.find_open_prs_by_head":
    _find_n += 1
    if _find_n == 1:
      res = {"prs": []}
    else:
      res = {"prs": [{"number": 42, "repo": p["repo"], "url": "https://example.test/pr/42", "head_ref": p["head_ref"], "head_sha": "sha1", "base_ref": "main", "base_sha": "base1", "state": "OPEN", "is_draft": False, "mergeable": "MERGEABLE", "merge_state_status": "CLEAN", "author": "worker", "body": "<!-- EXECUTORS:START -->\n- worker\n<!-- EXECUTORS:END -->", "changed_files": [{"path": "app.py", "additions": 1, "deletions": 1}], "checks": [], "reviews": [], "comments": []}]}
  elif m == "forge.fetch_pr_snapshot":
    res = {"number": p["pr_number"], "repo": p["repo"], "url": "https://example.test/pr/42", "head_ref": "feat/t1", "head_sha": "sha1", "base_ref": "main", "base_sha": "base1", "state": "OPEN", "is_draft": False, "mergeable": "MERGEABLE", "merge_state_status": "CLEAN", "author": "worker", "body": "<!-- EXECUTORS:START -->\n- worker\n<!-- EXECUTORS:END -->", "changed_files": [{"path": "app.py", "additions": 1, "deletions": 1}], "checks": [], "reviews": [], "comments": []}
  elif m == "forge.compare_commits":
    res = {"files": [{"path": "app.py", "additions": 1, "deletions": 1}]}
  elif m == "forge.current_actor":
    res = {"actor": "owner"}
  elif m == "forge.squash_merge":
    res = {"merged": True, "sha": "merge1", "message": "merged"}
  elif m == "tracker.extract_refs":
    res = {"refs": []}
  elif m == "reviewer.evaluate":
    res = {"status": "CLEAN", "reason": "ok", "findings": [], "details": {}}
  elif m == "reviewer.health":
    res = {"ext_rev": {"registered": True, "enabled": True, "paused": False}}
  elif m == "action.describe":
    res = {"actions": {"run": {"read_only": True, "mutating": False, "description": "check"}}}
  elif m == "action.run":
    res = {"decision": "pass", "reason": "clean"}
  else:
    res = {"ok": True}
  print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": res}), flush=True)
"""


def install_fake_app(
    home: Path,
    name: str,
    provides: Sequence[str],
    *,
    aliases: Sequence[str] = (),
    guard: Mapping[str, Any] | None = None,
) -> None:
    app_dir = home / "apps" / name
    app_dir.mkdir(parents=True, exist_ok=True)
    script = FAKE_APP_PY.replace("__APP__", name).replace("__PROVIDES__", json.dumps(list(provides))).encode("utf-8")
    manifest_obj: dict[str, Any] = {
        "schema": 1,
        "api_version": 1,
        "name": name,
        "version": "1.0.0",
        "aliases": list(aliases),
        "provides": list(provides),
        "summary": f"Fake {name}",
        "entrypoint": "main.py",
        "files": {"main.py": _sha(script)},
        "actions": {"run": {"read_only": True, "mutating": False, "description": "check"}} if "hooks" in provides else {},
    }
    if guard is not None:
        manifest_obj["guard"] = dict(guard)
    manifest = _jb(manifest_obj)
    (app_dir / "main.py").write_bytes(script)
    (app_dir / "app.json").write_bytes(manifest)
    fmap = {"app.json": _sha(manifest), "main.py": _sha(script)}
    trust.set_readonly(app_dir / "main.py", executable=True)
    trust.set_readonly(app_dir / "app.json")
    trust.update_apps_lock(
        home,
        lambda d: d["apps"].__setitem__(
            name,
            {
                "version": "1.0.0",
                "api_version": 1,
                "source": "official",
                "source_url": trust.OFFICIAL_INDEX_URL,
                "kind": "script",
                "platform": mkt.current_platform(),
                "entrypoint": "main.py",
                "files": fmap,
                "installed_at": "2026-01-01T00:00:00Z",
            },
        ),
    )
