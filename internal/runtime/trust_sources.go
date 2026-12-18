package runtime

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

// SourceSpec describes a normalized external app or preset source repository.
type SourceSpec struct {
	Name    string  `json:"name"`
	URL     string  `json:"url"`
	Repo    *string `json:"repo"`
	Ref     string  `json:"ref"`
	Auth    string  `json:"auth"`
	AddedAt string  `json:"added_at"`
}

// NormalizeSourceOptions configures optional fields for NormalizeSourceURL.
type NormalizeSourceOptions struct{ Name, Ref, Auth, AddedAt, DefaultHost string }

func splitNonEmpty(s, sep string) []string {
	var out []string
	for _, p := range strings.Split(s, sep) {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// NormalizeSourceURL validates and normalizes an HTTPS, SSH, or owner/repo source URL.
func NormalizeSourceURL(rawURL string, opts NormalizeSourceOptions) (SourceSpec, error) {
	raw := strings.TrimSpace(rawURL)
	rf := firstNonEmptyRT(strings.TrimSpace(opts.Ref), "main")
	auth := firstNonEmptyRT(strings.TrimSpace(opts.Auth), "auto")
	if raw == "" {
		return SourceSpec{}, trustErr("TRUST_ERROR", "empty source URL", nil)
	}
	if err := trustClean(raw, "source URL"); err != nil {
		return SourceSpec{}, err
	}
	if auth != "auto" {
		return SourceSpec{}, trustErr("TRUST_ERROR", fmt.Sprintf("bad auth:%q", auth), nil)
	}
	if strings.HasPrefix(rf, "-") || strings.HasPrefix(rf, "/") || strings.ContainsAny(rf, "\\ \t\r\n") || strings.Contains(rf, "..") {
		return SourceSpec{}, trustErr("TRUST_ERROR", fmt.Sprintf("bad ref:%q", opts.Ref), nil)
	}
	var repo *string
	uStr, inf := raw, ""
	if trustORRe.MatchString(raw) {
		dh := strings.ToLower(firstNonEmptyRT(strings.TrimSpace(opts.DefaultHost), strings.TrimSpace(os.Getenv("DELIVERY_GATE_SOURCE_HOST"))))
		if dh == "" || strings.HasPrefix(dh, "-") || strings.ContainsAny(dh, "/ \t\r\n") {
			return SourceSpec{}, trustErr("TRUST_ERROR", fmt.Sprintf("source URL requires scheme/host:%q", raw), nil)
		}
		parts := strings.SplitN(raw, "/", 2)
		o, err := trustID(parts[0], "owner", "TRUST_ERROR")
		if err != nil {
			return SourceSpec{}, err
		}
		rn, err := trustID(strings.TrimSuffix(parts[1], ".git"), "source", "TRUST_ERROR")
		if err != nil {
			return SourceSpec{}, err
		}
		r := o + "/" + rn
		repo, uStr, inf = &r, fmt.Sprintf("https://%s/%s/%s", dh, o, rn), rn
	} else if m := trustSSHRe.FindStringSubmatch(raw); m != nil {
		u, host, pp := m[1], m[2], m[3]
		if strings.HasPrefix(u, "-") || strings.HasPrefix(host, "-") || strings.Contains(pp, "..") || strings.Contains(pp, "\\") {
			return SourceSpec{}, trustErr("TRUST_ERROR", fmt.Sprintf("bad ssh:%q", raw), nil)
		}
		segs := splitNonEmpty(strings.TrimLeft(pp, "/"), "/")
		if len(segs) == 0 {
			return SourceSpec{}, trustErr("TRUST_ERROR", fmt.Sprintf("bad ssh:%q", raw), nil)
		}
		var err error
		if inf, err = trustID(strings.TrimSuffix(segs[len(segs)-1], ".git"), "source", "TRUST_ERROR"); err != nil {
			return SourceSpec{}, err
		}
		if len(segs) == 2 {
			o, err := trustID(segs[0], "owner", "TRUST_ERROR")
			if err != nil {
				return SourceSpec{}, err
			}
			r := o + "/" + inf
			repo, uStr = &r, fmt.Sprintf("%s@%s:%s.git", u, strings.ToLower(host), r)
		}
	} else {
		p, err := url.Parse(raw)
		if err != nil {
			return SourceSpec{}, trustErr("TRUST_ERROR", fmt.Sprintf("bad URL:%q", raw), err)
		}
		sc, host := strings.ToLower(p.Scheme), strings.ToLower(p.Hostname())
		if (sc != "https" && sc != "ssh") || host == "" || p.RawQuery != "" || p.Fragment != "" || strings.HasPrefix(host, "-") {
			return SourceSpec{}, trustErr("TRUST_ERROR", fmt.Sprintf("bad URL:%q", raw), nil)
		}
		if p.User != nil {
			if sc == "https" {
				return SourceSpec{}, trustErr("TRUST_ERROR", "credentials forbidden", nil)
			}
			if strings.HasPrefix(p.User.Username(), "-") {
				return SourceSpec{}, trustErr("TRUST_ERROR", fmt.Sprintf("bad URL:%q", raw), nil)
			}
		}
		segs := splitNonEmpty(p.Path, "/")
		if len(segs) == 0 || slices.Contains(segs, "..") || strings.Contains(p.Path, "\\") {
			return SourceSpec{}, trustErr("TRUST_ERROR", fmt.Sprintf("bad path:%q", raw), nil)
		}
		if sc == "https" && segs[len(segs)-1] == "index.json" {
			cand := strings.Split(host, ".")[0]
			if len(segs) >= 2 {
				cand = segs[len(segs)-2]
			}
			if inf, err = trustID(cand, "source", "TRUST_ERROR"); err != nil {
				return SourceSpec{}, err
			}
		} else if sc == "https" {
			if len(segs) != 2 {
				return SourceSpec{}, trustErr("TRUST_ERROR", fmt.Sprintf("bad HTTPS source:%q", raw), nil)
			}
			o, err := trustID(segs[0], "owner", "TRUST_ERROR")
			if err != nil {
				return SourceSpec{}, err
			}
			if inf, err = trustID(strings.TrimSuffix(segs[1], ".git"), "source", "TRUST_ERROR"); err != nil {
				return SourceSpec{}, err
			}
			r := o + "/" + inf
			repo, uStr = &r, fmt.Sprintf("https://%s/%s/%s", strings.ToLower(p.Host), o, inf)
		} else {
			if inf, err = trustID(strings.TrimSuffix(segs[len(segs)-1], ".git"), "source", "TRUST_ERROR"); err != nil {
				return SourceSpec{}, err
			}
			if len(segs) == 2 {
				o, err := trustID(segs[0], "owner", "TRUST_ERROR")
				if err != nil {
					return SourceSpec{}, err
				}
				r := o + "/" + inf
				repo = &r
			}
		}
	}
	nm, err := trustID(firstNonEmptyRT(opts.Name, inf), "source", "TRUST_ERROR")
	if err != nil {
		return SourceSpec{}, err
	}
	addedAt := firstNonEmptyRT(opts.AddedAt, time.Now().UTC().Format(time.RFC3339))
	return SourceSpec{Name: nm, URL: uStr, Repo: repo, Ref: rf, Auth: auth, AddedAt: addedAt}, nil
}

func dedupeSources(items []any) ([]map[string]any, error) {
	out, seen := make([]map[string]any, 0, len(items)), map[string]bool{}
	for _, item := range items {
		raw, ok := item.(map[string]any)
		if !ok {
			return nil, trustErr("TRUST_ERROR", "bad source entry", nil)
		}
		nm, err := trustID(raw["name"], "source", "TRUST_ERROR")
		if err != nil {
			return nil, err
		}
		u, okU := raw["url"].(string)
		rf := "main"
		if v, has := raw["ref"]; has {
			s, ok := v.(string)
			if !ok {
				return nil, trustErr("TRUST_ERROR", "bad source", nil)
			}
			rf = s
		}
		au := "auto"
		if v, has := raw["auth"]; has {
			au, _ = v.(string)
		}
		var rp any
		if v, has := raw["repo"]; has && v != nil {
			s, ok := v.(string)
			if !ok || !trustORRe.MatchString(s) {
				return nil, trustErr("TRUST_ERROR", "bad source", nil)
			}
			rp = s
		}
		at := strVal(raw["added_at"])
		us, rfs := strings.TrimSpace(u), strings.TrimSpace(rf)
		if !okU || us == "" || rfs == "" || au != "auto" || strings.HasPrefix(us, "-") || strings.HasPrefix(rfs, "-") {
			return nil, trustErr("TRUST_ERROR", "bad source", nil)
		}
		if m := trustSSHRe.FindStringSubmatch(us); m != nil {
			if strings.HasPrefix(m[1], "-") || strings.HasPrefix(m[2], "-") {
				return nil, trustErr("TRUST_ERROR", "bad source url", nil)
			}
		} else {
			ps, err := url.Parse(us)
			if err != nil {
				return nil, trustErr("TRUST_ERROR", "bad source url", err)
			}
			sc := strings.ToLower(ps.Scheme)
			if (sc != "https" && sc != "ssh") || ps.Hostname() == "" || strings.HasPrefix(ps.Hostname(), "-") || (ps.User != nil && strings.HasPrefix(ps.User.Username(), "-")) {
				return nil, trustErr("TRUST_ERROR", "bad source url", nil)
			}
		}
		for _, pair := range [][2]string{{u, "url"}, {rf, "ref"}, {at, "added_at"}} {
			if err := trustClean(pair[0], pair[1]); err != nil {
				return nil, err
			}
		}
		if seen[nm] {
			return nil, trustErr("TRUST_ERROR", "dup source:"+nm, nil)
		}
		seen[nm] = true
		out = append(out, map[string]any{"name": nm, "url": us, "repo": rp, "ref": rfs, "auth": au, "added_at": at})
	}
	return out, nil
}

// LoadSources loads and validates sources.json from homeDir.
func LoadSources(homeDir string) ([]map[string]any, error) {
	p := SourcesPath(homeDir)
	if err := trustNoSym(p); err != nil {
		return nil, err
	}
	if !pathExists(p) {
		return []map[string]any{}, nil
	}
	if err := AssertTrustedPath(p, homeDir, true, nil); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, trustErr("TRUST_ERROR", fmt.Sprintf("bad sources.json:%v", err), err)
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, trustErr("TRUST_ERROR", fmt.Sprintf("bad sources.json:%v", err), err)
	}
	sc, okSc := asIntStrict(raw["schema"])
	items, okIt := raw["sources"].([]any)
	if !okSc || sc != 1 || !okIt {
		return nil, trustErr("TRUST_ERROR", "bad sources.json", nil)
	}
	return dedupeSources(items)
}

// SaveSources atomically writes validated sources.json with mode 0600.
func SaveSources(homeDir string, sources []map[string]any) (string, error) {
	items := make([]any, len(sources))
	for i, s := range sources {
		items[i] = s
	}
	clean, err := dedupeSources(items)
	if err != nil {
		return "", err
	}
	return atomicWriteJSON(SourcesPath(homeDir), map[string]any{"schema": 1, "sources": clean}, 0o600)
}
