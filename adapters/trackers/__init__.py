def hit(x, k, mk, *req, par=False):
  ls = {l.strip() for l in (x.get(k) or "").splitlines()}
  return mk in ls or (not any(l.startswith(("<!-- ", "Part of ") if par else "<!-- ") for l in ls) and all(r in ls for r in req))
