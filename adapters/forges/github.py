"""GitHub ForgePort."""
import base64, inspect, json, re, subprocess
from typing import Any, Callable, Sequence
from urllib.parse import quote as _q
from core import models as M

Runner = Callable[..., M.ExecResult]
SHA40_RE, API_MUT_RE, _j = re.compile(r"\b([0-9a-fA-F]{40})\b"), re.compile(r"/(?:reviews|statuses|check-runs)(?:$|[/?])"), json.loads
class ForgeError(RuntimeError): pass
def run_cmd(cmd, input_text=None):
  p = subprocess.run(list(cmd), input=input_text, capture_output=True, text=True, check=False)
  return M.ExecResult(p.returncode, p.stdout, p.stderr)
def _inv(r, cmd, inp=None):
  if inp is None: return r(cmd)
  ps = inspect.signature(r).parameters
  return r(cmd, input_text=inp) if "input_text" in ps or any(p.kind == p.VAR_KEYWORD for p in ps.values()) else r(cmd, inp)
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
def _guard_gh(_t: str, tokens: Sequence[str]) -> M.GuardDecision | None:
  if not tokens or tokens[0].replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe") != "gh": return None
  args, deny = tokens[1:], lambda r: M.GuardDecision("deny", r)
  sub, act, rs = (args[0].lower() if args else ""), (args[1].lower() if len(args) > 1 else ""), " ".join(args[1:])
  if (sub, act) == ("repo", "delete") or (sub == "pr" and act in ("review", "close", "reopen", "create")): return deny("blocked")
  if sub == "pr" and re.search(r"--add-label(?:=|\s+)\S*no-review", rs, re.I): return deny("blocked")
  if (sub, act) == ("pr", "merge"):
    if re.search(r"(?:^|\s)--(?:admin|auto)(?:\s|$)", rs, re.I): return deny("blocked")
    return M.GuardDecision("ask", "merge") if re.search(r"(?:^|\s)--match-head-commit(?:=|\s+)[0-9a-fA-F]{40}(?:\s|$)", rs) else deny("missing --match-head-commit")
  if sub != "api": return None
  if re.search(r"(?:^|\s)graphql(?:\s|$)|(?:merge|close)PullRequest|enablePullRequestAutoMerge", rs, re.I): return deny("blocked")
  if any(re.search(r"/merge(?:$|\?)", a) for a in args[1:]): return deny("blocked")
  imp = bool(re.search(r"(?:^|\s)(?:-[fF]|--(?:raw-)?field|--input)(?:=|\s|$)", rs))
  mr = re.search(r"(?:^|\s)(?:-X\s*|--method(?:=|\s+))([A-Za-z]+)", rs)
  m = mr.group(1).upper() if mr else next((a.upper() for a in args[1:] if a.upper() in ("POST", "PUT", "PATCH", "DELETE")), "POST" if imp else "GET")
  return deny("blocked") if m in ("POST", "PUT", "PATCH", "DELETE") and any(API_MUT_RE.search(a) for a in args[1:]) else None
class GitHubForge:
  kind, protected_path_globs = "github", (".github/workflows/**",)
  def __init__(self, runner: Runner | None = None, default_repo: str = "") -> None: self._r, self.default_repo = runner or run_cmd, default_repo
  @classmethod
  def from_config(cls, config: M.ProjectConfig, _env: Any = None) -> "GitHubForge": return cls(default_repo=config.forge.repo)
  def fetch_pr_snapshot(self, repo: str, pr_number: int) -> M.PRSnapshot:
    gl, b = (lambda s, k=None: gh_list(self._r, f"repos/{repo}/{s}", k)), f"pulls/{pr_number}"
    pr = gh_api(self._r, f"repos/{repo}/{b}"); sha = _s(pr.get("head"), "sha")
    try: files, fst = tuple(_cf(f) for f in gl(f"{b}/files")), "ok"
    except Exception: files, fst = (), "error"
    cmts = tuple(M.CommitInfo(c["sha"], _s(c.get("commit"), "message"), tuple(p["sha"] for p in c.get("parents") or () if "sha" in p)) for c in gl(f"{b}/commits"))
    revs = tuple(M.ReviewRecord(_s(u := rv.get("user") or {}, "login"), _s(rv, "state").upper(), _s(rv, "commit_id"), u.get("type") == "Bot" or _s(u, "login").endswith("[bot]"), _s(rv, "body")) for rv in gl(f"{b}/reviews"))
    coms = tuple(M.CommentRecord(_s(c, "id"), _s(c.get("user"), "login"), _s(c, "body"), _s(c, "created_at")) for c in gl(f"issues/{pr_number}/comments"))
    return _snap(repo, pr, files_status=fst, changed_files=files, commits=cmts, checks=self._checks(gl, sha), reviews=revs, comments=coms)
  def _checks(self, gl, sha):
    if not sha: return ()
    out = [M.CheckResult(_s(c, "name"), _s(c, "status"), c.get("conclusion")) for c in gl(f"commits/{sha}/check-runs", "check_runs")]
    for run in gl(f"actions/runs?head_sha={sha}", "workflow_runs"):
      if not (rid := run.get("id")): continue
      for j in gl(f"actions/runs/{rid}/jobs", "jobs"):
        st = tuple({"name": _s(s, "name"), "status": _s(s, "status"), "conclusion": s.get("conclusion")} for s in j.get("steps") or ())
        cr = M.CheckResult(_s(j, "name") or _s(run, "name"), _s(j, "status"), j.get("conclusion"), st)
        if (ix := next((i for i, x in enumerate(out) if not x.is_commit_status and x.name == cr.name and not x.steps), None)) is not None: out[ix] = cr
        else: out.append(cr)
    seen = set()
    for s in gl(f"commits/{sha}/statuses"):
      if (cx := _s(s, "context")) in seen: continue
      seen.add(cx); rw = _s(s, "state").lower()
      out.append(M.CheckResult(cx, "in_progress" if rw == "pending" else "completed", None if rw == "pending" else ("success" if rw == "success" else "failure"), is_commit_status=True))
    return tuple(out)
  def find_open_prs_by_head(self, repo: str, head_ref: str) -> Sequence[M.PRSnapshot]:
    qh = head_ref if ":" in head_ref else f"{repo.split('/', 1)[0]}:{head_ref}"
    return tuple(_snap(repo, p) for p in gh_list(self._r, f"repos/{repo}/pulls?state=open&head={_q(qh)}"))
  def compare_commits(self, repo: str, base_oid: str, head_oid: str) -> Sequence[M.ChangedFile]:
    return tuple(_cf(f) for f in (gh_api(self._r, f"repos/{repo}/compare/{base_oid}...{head_oid}") or {}).get("files") or ())
  def fetch_codeowners(self, repo: str, default_branch: str) -> M.CodeownersSnapshot:
    rules, rq = [], _q(default_branch)
    for p in (".github/", "", "docs/"):
      r = _inv(self._r, ["gh", "api", f"repos/{repo}/contents/{p}CODEOWNERS?ref={rq}"])
      if r.exit_code:
        if _404(m := (r.stderr or r.stdout).strip()): continue
        return M.CodeownersSnapshot("error", (), error=m or str(r.exit_code))
      try:
        d = _j(r.stdout); rw = _s(d, "content")
        tx = base64.b64decode(rw).decode(errors="replace") if d.get("encoding") == "base64" else rw
      except (ValueError, KeyError) as e: return M.CodeownersSnapshot("error", (), error=str(e))
      rules.extend(ln for ln in tx.splitlines() if ln.strip())
    return M.CodeownersSnapshot("ok", tuple(rules))
  def ensure_remote_branch(self, repo: str, branch: str, from_ref: str) -> str:
    rp, ref = f"repos/{repo}", lambda p: _inv(self._r, ["gh", "api", f"{rp}/{p}"])
    if (r := ref(f"git/ref/heads/{_q(branch)}")).exit_code == 0: return str(_j(r.stdout)["object"]["sha"])
    if not _404(r.stderr or r.stdout): raise ForgeError((r.stderr or r.stdout).strip() or "branch")
    rr = ref(f"git/ref/heads/{_q(from_ref)}")
    oid = str(_j(rr.stdout)["object"]["sha"] if rr.exit_code == 0 else gh_api(self._r, f"{rp}/commits/{_q(from_ref)}")["sha"])
    gh_api(self._r, f"{rp}/git/refs", method="POST", payload={"ref": f"refs/heads/{branch}", "sha": oid})
    return oid
  def post_comment(self, repo: str, pr_number: int, body: str) -> None: gh_api(self._r, f"repos/{repo}/issues/{pr_number}/comments", method="POST", payload={"body": body})
  def squash_merge(self, repo: str, pr_number: int, expected_head_sha: str) -> M.MergeOutcome:
    r = _inv(self._r, ["gh", "pr", "merge", str(pr_number), "--repo", repo, "--squash", "--match-head-commit", expected_head_sha])
    if r.exit_code == 0:
      m = SHA40_RE.search(r.stdout); oid = m.group(1) if m else ""
      if not oid:
        try: oid = _s(gh_api(self._r, f"repos/{repo}/pulls/{pr_number}"), "merge_commit_sha")
        except Exception: oid = ""
      return M.MergeOutcome(True, oid)
    m = (r.stderr or r.stdout).strip()
    return M.MergeOutcome(False, "", drifted=any(k in m.lower() for k in ("409", "422", "match-head", "mismatch", "modified", "expected head")), error=m or str(r.exit_code))
  def guard_rules(self) -> Sequence[M.CommandGuardRule]: return (M.CommandGuardRule("github-forge", _guard_gh),)
