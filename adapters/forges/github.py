"""GitHub ForgePort."""
import inspect, json, re, subprocess, time
from typing import Callable, Mapping, Sequence
from urllib.parse import quote as _q
from core import models as M

Runner = Callable[..., M.ExecResult]
API_MUT_RE, _j = re.compile(r"/(?:reviews|statuses|check-runs)(?:$|[/?])"), json.loads
GH_GUARD_DEFAULTS: dict[str, str] = {
  "pr_create_slot": "allow",
  "pr_create": "ask",
  "pr_close": "ask",
  "pr_reopen": "ask",
  "pr_review": "ask",
  "pr_merge_admin": "deny",
}
_GH_GUARD_VERDICTS = frozenset(("allow", "ask", "deny"))
class ForgeError(RuntimeError): pass
CR, MO = M.CheckResult, M.MergeOutcome
def run_cmd(cmd, input_text=None):
  p = subprocess.run(list(cmd), input=input_text, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
  return M.ExecResult(p.returncode, p.stdout, p.stderr)
def _inv(r, cmd, inp=None):
  if inp is None: return r(cmd)
  ps = inspect.signature(r).parameters
  return r(cmd, input_text=inp) if "input_text" in ps or any(p.kind == 4 for p in ps.values()) else r(cmd, inp)
def gh_api(r, ep, *, paginate=False, method="GET", payload=None):
  cmd = ["gh", "api"] + (["--paginate", "--slurp"] if paginate else []) + (["-X", method] if method != "GET" else []) + (["--input", "-"] if (pl := payload is not None) else []) + [ep]
  res = _inv(r, cmd, json.dumps(payload) if pl else None)
  if res.exit_code: raise ForgeError((res.stderr or res.stdout).strip() or str(res.exit_code))
  return _j(res.stdout) if res.stdout.strip() else None
def gh_list(r, ep, key=None):
  if "per_page=" not in ep: ep += ("&" if "?" in ep else "?") + "per_page=100"
  d = gh_api(r, ep, paginate=True)
  if isinstance(d, dict): return list(d.get(key, [])) if key else [d]
  if not isinstance(d, list): return []
  if key: return [x for p in d if isinstance(p, dict) for x in (p[key] or () if key in p else [p])]
  return [i for p in d for i in p] if d and all(isinstance(x, list) for x in d) else list(d)
_s = lambda m, k, df="": str((m or {}).get(k) or df)
_404 = lambda m: "404" in (l := m.lower()) or "not found" in l
_pb = lambda p: sum(len(l[1:].encode()) for l in ("\n" + p).split("\n@@ ", 1)[1].splitlines() if l.startswith("+")) if "@@ " in p else 0
_cf = lambda i: M.ChangedFile(str(i["filename"]), int(i.get("additions") or 0), int(i.get("deletions") or 0), _pb(p := _s(i, "patch")), _s(i, "status", "modified"), i.get("previous_filename"), p)
_mg = lambda pr: u if (u := _s(pr, "mergeable").upper()) in ("MERGEABLE", "CONFLICTING", "UNKNOWN") else ("MERGEABLE" if pr.get("mergeable") is True else ("CONFLICTING" if pr.get("mergeable") is False or _s(pr, "mergeable_state").lower() == "dirty" else "UNKNOWN"))
def _snap(repo, p, **kw):
  hd, bs = p.get("head") or {}, p.get("base") or {}
  lbs = tuple(str(x["name"]) for x in p.get("labels") or () if isinstance(x, dict) and x.get("name"))
  return M.PRSnapshot(repo, int(p["number"]), _s(p, "state", "open").upper(), bool(p.get("draft")), _mg(p), _s(hd, "ref"), _s(hd, "sha"), _s(bs, "ref"), _s(bs, "sha"), _s(p, "title"), _s(p, "body"), _s(p.get("user"), "login"), lbs, **kw)
def _resolve_gh_guard(raw: Mapping[str, str] | None) -> dict[str, str]:
  out = dict(GH_GUARD_DEFAULTS)
  if raw is None: return out
  if not isinstance(raw, Mapping): raise ValueError("forge.gh_guard must be a mapping")
  for k, v in raw.items():
    if not isinstance(k, str) or k not in GH_GUARD_DEFAULTS: raise ValueError(f"unknown forge.gh_guard key: {k!r}")
    if not isinstance(v, str) or v not in _GH_GUARD_VERDICTS: raise ValueError(f"invalid forge.gh_guard verdict for {k!r}: {v!r}")
    out[k] = v
  return out
def _gh_verdict(action: str, reason: str) -> M.GuardDecision | None:
  if action == "allow": return None
  return M.GuardDecision("ask" if action == "ask" else "deny", reason)
def _make_gh_guard(policy: Mapping[str, str]):
  pol = _resolve_gh_guard(policy)
  def _guard(tool_name: str, tokens: Sequence[str]) -> M.GuardDecision | None:
    if not tokens or tokens[0].replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe") != "gh": return None
    args, sr, D = tokens[1:], re.search, (lambda r="blocked": M.GuardDecision("deny", r))
    r1, sub, act = args[1:], (args[0].lower() if args else ""), (args[1].lower() if len(args) > 1 else "")
    rs, _M = " ".join(r1), "POST PUT PATCH DELETE".split()
    if (sub, act) == ("repo", "delete"): return D()
    if sub == "pr" and sr(r"--add-label(?:=|\s+)\S*no-review", rs, re.I): return D()
    if sub == "pr" and act == "create":
      tn = str(tool_name or "").strip()
      key = "pr_create_slot" if (tn == "slot_exec" or (tn.startswith("mcp_") and tn.endswith("_slot_exec"))) else "pr_create"
      return _gh_verdict(pol[key], f"gh pr create ({key})")
    if sub == "pr" and act in ("close", "reopen", "review"):
      return _gh_verdict(pol[f"pr_{act}"], f"gh pr {act}")
    if (sub, act) == ("pr", "merge"):
      if sr(r"(?:^|\s)--auto(?:=|\s|$)", rs, re.I): return D()
      if sr(r"(?:^|\s)--admin(?:=|\s|$)", rs, re.I): return _gh_verdict(pol["pr_merge_admin"], "gh pr merge --admin")
      return M.GuardDecision("ask", "merge") if sr(r"(?:^|\s)--match-head-commit(?:=|\s+)[0-9a-fA-F]{40}(?:\s|$)", rs) else D("missing --match-head-commit")
    if sub != "api": return None
    if sr(r"(?:^|\s)graphql(?:\s|$)|(?:merge|close)PullRequest|enablePullRequestAutoMerge", rs, re.I) or any(sr(r"/merge(?:$|\?)", a) for a in r1): return D()
    imp = bool(sr(r"(?:^|\s)(?:-[fF]|--(?:raw-)?field|--input)(?:=|\s|$)", rs))
    mr = sr(r"(?:^|\s)(?:-X\s*|--method(?:=|\s+))([A-Za-z]+)", rs)
    m = mr.group(1).upper() if mr else next((a.upper() for a in r1 if a.upper() in _M), "POST" if imp else "GET")
    return D() if m in _M and any(API_MUT_RE.search(a) for a in r1) else None
  return _guard
_guard_gh = _make_gh_guard(GH_GUARD_DEFAULTS)
class GitHubForge:
  kind, protected_path_globs = "github", (".github/workflows/**",)
  def __init__(self, runner: Runner | None = None, default_repo: str = "", sleep_fn: Callable[[float], None] = time.sleep, *, protect_workflows: bool = True, gh_guard: Mapping[str, str] | None = None) -> None:
    self._r, self.default_repo, self._sleep, self._actor = runner or run_cmd, default_repo, sleep_fn, None
    self.protected_path_globs = (".github/workflows/**",) if protect_workflows else ()
    self.gh_guard = _resolve_gh_guard(gh_guard)
  @classmethod
  def from_config(cls, config: M.ProjectConfig, _env: object = None) -> "GitHubForge":
    opts = config.forge.options
    return cls(default_repo=config.forge.repo, protect_workflows=bool(opts.get("protect_workflows", True)), gh_guard=opts.get("gh_guard"))
  def _review_decision(self, repo: str, pr_number: int, pr: dict) -> str:
    for k in ("reviewDecision", "review_decision"):
      if k in pr: return _s(pr, k).strip().upper()
    try:
      r = _inv(self._r, ["gh", "pr", "view", str(pr_number), "--repo", repo, "--json", "reviewDecision"])
      if r.exit_code != 0 or not r.stdout.strip(): return "ERROR"
      d = _j(r.stdout)
      if not isinstance(d, dict) or "reviewDecision" not in d: return "ERROR"
      return _s(d, "reviewDecision").strip().upper()
    except Exception:
      return "ERROR"
  def fetch_pr_snapshot(self, repo: str, pr_number: int) -> M.PRSnapshot:
    gl, b = (lambda s, k=None: gh_list(self._r, f"repos/{repo}/{s}", k)), f"pulls/{pr_number}"
    pr = gh_api(self._r, f"repos/{repo}/{b}"); sha = _s(pr.get("head"), "sha")
    try: files, fst = tuple(_cf(f) for f in gl(f"{b}/files")), "ok"
    except Exception: files, fst = (), "error"
    cmts = tuple(M.CommitInfo(c["sha"], _s(c.get("commit"), "message"), tuple(p["sha"] for p in c.get("parents") or () if "sha" in p)) for c in gl(f"{b}/commits"))
    revs = tuple(M.ReviewRecord(_s(u := rv.get("user") or {}, "login"), _s(rv, "state").upper(), _s(rv, "commit_id"), u.get("type") == "Bot" or _s(u, "login").endswith("[bot]"), _s(rv, "body"), _s(rv, "submitted_at") or _s(rv, "submittedAt")) for rv in gl(f"{b}/reviews"))
    coms = tuple(M.CommentRecord(_s(c, "id"), _s(c.get("user"), "login"), _s(c, "body"), _s(c, "created_at")) for c in gl(f"issues/{pr_number}/comments"))
    return _snap(repo, pr, files_status=fst, changed_files=files, commits=cmts, checks=self._checks(gl, sha), reviews=revs, comments=coms, review_decision=self._review_decision(repo, pr_number, pr))
  def _checks(self, gl, sha):
    if not sha: return ()
    out = [CR(_s(c, "name"), _s(c, "status"), c.get("conclusion")) for c in gl(f"commits/{sha}/check-runs", "check_runs")]
    for run in gl(f"actions/runs?head_sha={sha}", "workflow_runs"):
      if not (rid := run.get("id")): continue
      for j in gl(f"actions/runs/{rid}/jobs", "jobs"):
        st = tuple({"name": _s(s, "name"), "status": _s(s, "status"), "conclusion": s.get("conclusion")} for s in j.get("steps") or ())
        cr = CR(_s(j, "name") or _s(run, "name"), _s(j, "status"), j.get("conclusion"), st)
        if (ix := next((i for i, x in enumerate(out) if not x.is_commit_status and x.name == cr.name and not x.steps), None)) is not None: out[ix] = cr
        else: out.append(cr)
    seen = set()
    for s in gl(f"commits/{sha}/statuses"):
      if (cx := _s(s, "context")) in seen: continue
      seen.add(cx); rw = _s(s, "state").lower()
      out.append(CR(cx, "in_progress" if rw == "pending" else "completed", None if rw == "pending" else ("success" if rw == "success" else "failure"), is_commit_status=True))
    return tuple(out)
  def find_open_prs_by_head(self, repo: str, head_ref: str) -> Sequence[M.PRSnapshot]:
    qh = head_ref if ":" in head_ref else f"{repo.split('/', 1)[0]}:{head_ref}"
    return tuple(_snap(repo, p) for p in gh_list(self._r, f"repos/{repo}/pulls?state=open&head={_q(qh)}"))
  def compare_commits(self, repo: str, base_oid: str, head_oid: str) -> Sequence[M.ChangedFile]:
    return tuple(_cf(f) for f in (gh_api(self._r, f"repos/{repo}/compare/{base_oid}...{head_oid}") or {}).get("files") or ())
  def ensure_remote_branch(self, repo: str, branch: str, from_ref: str) -> str:
    rp = f"repos/{repo}"; hd = lambda x: _inv(self._r, ["gh", "api", f"{rp}/git/ref/heads/{_q(x)}"])
    if (r := hd(branch)).exit_code == 0: return str(_j(r.stdout)["object"]["sha"])
    if not _404(r.stderr or r.stdout): raise ForgeError((r.stderr or r.stdout).strip() or "branch")
    rr = hd(from_ref)
    oid = str(_j(rr.stdout)["object"]["sha"] if rr.exit_code == 0 else gh_api(self._r, f"{rp}/commits/{_q(from_ref)}")["sha"])
    gh_api(self._r, f"{rp}/git/refs", method="POST", payload={"ref": f"refs/heads/{branch}", "sha": oid})
    return oid
  def create_pr(self, repo: str, *, title: str, head: str, base: str, body: str = "") -> int:
    d = gh_api(self._r, f"repos/{repo}/pulls", method="POST", payload={"title": title, "head": head, "base": base, "body": body})
    if not isinstance(d, dict) or not d.get("number"): raise ForgeError("missing pull request number")
    return int(d["number"])
  def post_comment(self, repo: str, pr_number: int, body: str) -> None: gh_api(self._r, f"repos/{repo}/issues/{pr_number}/comments", method="POST", payload={"body": body})
  def squash_merge(self, repo: str, pr_number: int, expected_head_sha: str, *, sleep_fn: Callable[[float], None] | None = None) -> MO:
    r = _inv(self._r, ["gh", "pr", "merge", str(pr_number), "--repo", repo, "--squash", "--match-head-commit", expected_head_sha])
    if r.exit_code == 0:
      m = re.search(r"\b([0-9a-fA-F]{40})\b", r.stdout); oid = m.group(1) if m else ""
      if oid: return MO(True, oid)
      slp, err = sleep_fn or self._sleep, ""
      for i in range(3):
        try:
          oid = _s(gh_api(self._r, f"repos/{repo}/pulls/{pr_number}"), "merge_commit_sha")
          if re.fullmatch(r"[0-9a-fA-F]{40}", oid): return MO(True, oid)
          err = f"invalid merge_commit_sha: {oid}" if oid else "missing merge_commit_sha"
        except Exception as exc: err = str(exc) or type(exc).__name__
        if i < 2: slp(0.5)
      return MO(True, "", error=err or "missing merge_commit_sha")
    m = (r.stderr or r.stdout).strip()
    return MO(False, "", drifted=any(k in m.lower() for k in ("409", "422", "match-head", "mismatch", "modified", "expected head")), error=m or str(r.exit_code))
  def current_actor(self) -> str:
    if self._actor is not None: return self._actor
    try:
      r = _inv(self._r, ["gh", "api", "user", "--jq", ".login"])
      if r.exit_code == 0 and (login := r.stdout.strip()):
        self._actor = login
        return login
    except Exception: pass
    return ""
  def approve_pr(self, repo: str, pr_number: int, head_sha: str, body: str = "") -> None:
    msg = body or f"delivery-gate: approved verified head {head_sha[:12]}"
    r = _inv(self._r, ["gh", "api", f"repos/{repo}/pulls/{pr_number}/reviews", "-X", "POST", "-f", "event=APPROVE", "-f", f"commit_id={head_sha}", "-f", f"body={msg}"])
    if r.exit_code: raise ForgeError((r.stderr or r.stdout).strip() or str(r.exit_code))
  def guard_rules(self) -> Sequence[M.CommandGuardRule]: return (M.CommandGuardRule("github-forge", _make_gh_guard(self.gh_guard)),)
