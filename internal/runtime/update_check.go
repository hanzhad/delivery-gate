package runtime

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// UpdateCheckFileName is the cache file name inside DELIVERY_GATE_HOME.
	UpdateCheckFileName = "update-check.json"

	// UpdateCheckTTL is the minimum interval between remote update checks.
	UpdateCheckTTL = time.Hour

	// CoreReleaseLatestURL is the unauthenticated redirect endpoint for the latest core release.
	CoreReleaseLatestURL = "https://github.com/hanzhad/delivery-gate/releases/latest"

	// DefaultUpdateCheckTimeout bounds each unauthenticated update check request.
	DefaultUpdateCheckTimeout = 5 * time.Second

	updateCheckSchema = 1
)

// UpdateCheckCache stores cached core release and catalog ETag metadata in update-check.json.
type UpdateCheckCache struct {
	Schema          int    `json:"schema"`
	CheckedAt       string `json:"checked_at,omitempty"`
	LatestVersion   string `json:"latest_version,omitempty"`
	CoreETag        string `json:"core_etag,omitempty"`
	CatalogETag     string `json:"catalog_etag,omitempty"`
	CatalogUpdated  bool   `json:"catalog_updated,omitempty"`
	NotifiedVersion string `json:"notified_version,omitempty"`
}

// UpdateCheckOptions configures CheckForUpdates behavior.
type UpdateCheckOptions struct {
	CurrentVersion string
	ReleaseURL     string
	IndexURL       string
	Offline        bool
	Env            map[string]string
	Now            func() time.Time
	TTL            time.Duration
	HTTPClient     *http.Client
	Timeout        time.Duration
}

// UpdateCheckResult summarizes the outcome of CheckForUpdates.
type UpdateCheckResult struct {
	Cache           UpdateCheckCache `json:"cache"`
	CurrentVersion  string           `json:"current_version,omitempty"`
	LatestVersion   string           `json:"latest_version,omitempty"`
	UpdateAvailable bool             `json:"update_available"`
	Advisory        string           `json:"advisory,omitempty"`
	FromCache       bool             `json:"from_cache"`
	Skipped         bool             `json:"skipped,omitempty"`
}

// UpdateCheckCachePath returns the path to update-check.json inside homeDir.
func UpdateCheckCachePath(homeDir string) string {
	return filepath.Join(homeDir, UpdateCheckFileName)
}

// ReadUpdateCheckCache loads update-check.json from homeDir without network access.
func ReadUpdateCheckCache(homeDir string) (UpdateCheckCache, bool, error) {
	p := UpdateCheckCachePath(homeDir)
	if err := trustNoSym(p); err != nil {
		return UpdateCheckCache{}, false, err
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return UpdateCheckCache{}, false, nil
		}
		return UpdateCheckCache{}, false, err
	}
	var cache UpdateCheckCache
	if err := json.Unmarshal(raw, &cache); err != nil {
		return UpdateCheckCache{}, false, err
	}
	return cache, true, nil
}

// WriteUpdateCheckCache atomically persists update-check.json with mode 0600.
func WriteUpdateCheckCache(homeDir string, cache UpdateCheckCache) error {
	cache.Schema = updateCheckSchema
	_, err := atomicWriteJSON(UpdateCheckCachePath(homeDir), cache, 0o600)
	return err
}

func normalizeVersionTag(raw string) string {
	return strings.TrimPrefix(strings.TrimSpace(raw), "v")
}

func compareParsedSemver(a, b parsedSemver) int {
	switch {
	case a.major != b.major:
		if a.major > b.major {
			return 1
		}
		return -1
	case a.minor != b.minor:
		if a.minor > b.minor {
			return 1
		}
		return -1
	case a.patch != b.patch:
		if a.patch > b.patch {
			return 1
		}
		return -1
	case a.pre == b.pre:
		return 0
	case a.pre == "":
		return 1
	case b.pre == "":
		return -1
	case a.pre > b.pre:
		return 1
	default:
		return -1
	}
}

func isNewerVersion(latest, current string) bool {
	lNorm := normalizeVersionTag(latest)
	cNorm := normalizeVersionTag(current)
	if lNorm == "" || cNorm == "" || lNorm == cNorm {
		return false
	}
	lVer, okL := parseSimpleSemver(lNorm)
	cVer, okC := parseSimpleSemver(cNorm)
	if !okL || !okC {
		return false
	}
	return compareParsedSemver(lVer, cVer) > 0
}

func formatUpdateAdvisory(current, latest string) string {
	return fmt.Sprintf("Update available: delivery-gate %s (current %s). Run 'delivery-gate upgrade'.", normalizeVersionTag(latest), normalizeVersionTag(current))
}

func envLookup(env map[string]string, key string) string {
	if env != nil {
		return strings.TrimSpace(env[key])
	}
	return strings.TrimSpace(os.Getenv(key))
}

func isCIEnv(env map[string]string) bool {
	for _, key := range []string{"CI", "GITHUB_ACTIONS"} {
		val := strings.ToLower(envLookup(env, key))
		if val == "true" || val == "1" {
			return true
		}
	}
	return false
}

func isOfflineEnv(offlineFlag bool, env map[string]string) bool {
	return offlineFlag || envLookup(env, "DELIVERY_GATE_OFFLINE") == "1"
}

func consumeAdvisoryFromCache(homeDir string, cache *UpdateCheckCache, currentVersion string) (string, bool) {
	if cache == nil || !isNewerVersion(cache.LatestVersion, currentVersion) {
		return "", false
	}
	latest := normalizeVersionTag(cache.LatestVersion)
	if normalizeVersionTag(cache.NotifiedVersion) == latest {
		return "", false
	}
	cache.NotifiedVersion = latest
	if err := WriteUpdateCheckCache(homeDir, *cache); err != nil {
		return "", false
	}
	return formatUpdateAdvisory(currentVersion, latest), true
}

// ConsumeCachedUpdateAdvisory reads update-check.json without network calls
// and returns a one-time advisory string when a newer version is cached.
func ConsumeCachedUpdateAdvisory(homeDir, currentVersion string) (string, bool) {
	if strings.TrimSpace(homeDir) == "" {
		return "", false
	}
	cache, exists, err := ReadUpdateCheckCache(homeDir)
	if err != nil || !exists {
		return "", false
	}
	return consumeAdvisoryFromCache(homeDir, &cache, currentVersion)
}

func newUpdateCheckHTTPClient(base *http.Client, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = DefaultUpdateCheckTimeout
	}
	var client http.Client
	if base != nil {
		client = *base
	}
	client.Timeout = timeout
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &client
}

func extractTagFromLocation(loc string) string {
	trimmed := strings.TrimSpace(loc)
	if trimmed == "" {
		return ""
	}
	if u, err := url.Parse(trimmed); err == nil && u.Path != "" {
		trimmed = u.Path
	}
	_, after, ok := strings.Cut(trimmed, "/tag/")
	if !ok {
		return ""
	}
	tag := strings.Trim(after, "/")
	if idx := strings.IndexByte(tag, '/'); idx >= 0 {
		tag = tag[:idx]
	}
	return normalizeVersionTag(tag)
}

func validatePublicHTTPURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("invalid update check URL %q", rawURL)
	}
	return nil
}

func fetchCoreLatestQuiet(client *http.Client, releaseURL, prevETag string) (version, etag string, notModified bool, err error) {
	if err := validatePublicHTTPURL(releaseURL); err != nil {
		return "", "", false, err
	}
	req, err := http.NewRequest(http.MethodGet, releaseURL, nil)
	if err != nil {
		return "", "", false, err
	}
	req.Header.Set("User-Agent", "delivery-gate/update-check")
	if prevETag != "" {
		req.Header.Set("If-None-Match", prevETag)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", false, err
	}
	defer resp.Body.Close()

	etag = strings.TrimSpace(resp.Header.Get("ETag"))
	if resp.StatusCode == http.StatusNotModified {
		return "", firstNonEmptyRT(etag, prevETag), true, nil
	}
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return extractTagFromLocation(resp.Header.Get("Location")), etag, false, nil
	case http.StatusOK:
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if rerr != nil {
			return "", etag, false, rerr
		}
		var payload struct {
			TagName string `json:"tag_name"`
		}
		if json.Unmarshal(body, &payload) == nil && strings.TrimSpace(payload.TagName) != "" {
			return normalizeVersionTag(payload.TagName), etag, false, nil
		}
		return "", etag, false, nil
	default:
		return "", "", false, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
}

func fetchCatalogETagQuiet(client *http.Client, indexURL, prevETag string) (etag string, updated, notModified bool, err error) {
	if err := validatePublicHTTPURL(indexURL); err != nil {
		return "", false, false, err
	}
	req, err := http.NewRequest(http.MethodGet, indexURL, nil)
	if err != nil {
		return "", false, false, err
	}
	req.Header.Set("User-Agent", "delivery-gate/update-check")
	if prevETag != "" {
		req.Header.Set("If-None-Match", prevETag)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", false, false, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))

	etag = strings.TrimSpace(resp.Header.Get("ETag"))
	if resp.StatusCode == http.StatusNotModified {
		return firstNonEmptyRT(etag, prevETag), false, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", false, false, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	if prevETag != "" && etag != "" && etag != prevETag {
		return etag, true, false, nil
	}
	return firstNonEmptyRT(etag, prevETag), false, false, nil
}

// CheckForUpdates checks public core release and catalog endpoints using a 1h TTL cache and HTTP ETags.
// It skips network calls when offline, when running in CI, or while the cache is fresh.
func CheckForUpdates(homeDir string, opts UpdateCheckOptions) (UpdateCheckResult, error) {
	currentVer := normalizeVersionTag(firstNonEmptyRT(opts.CurrentVersion, Version))
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = UpdateCheckTTL
	}

	cache, hasCache, err := ReadUpdateCheckCache(homeDir)
	if err != nil {
		return UpdateCheckResult{}, err
	}
	cache.Schema = updateCheckSchema

	if isOfflineEnv(opts.Offline, opts.Env) || isCIEnv(opts.Env) {
		return UpdateCheckResult{
			Cache:           cache,
			CurrentVersion:  currentVer,
			LatestVersion:   cache.LatestVersion,
			UpdateAvailable: isNewerVersion(cache.LatestVersion, currentVer),
			FromCache:       hasCache,
			Skipped:         true,
		}, nil
	}

	if hasCache && cache.CheckedAt != "" {
		if checkedAt, perr := time.Parse(time.RFC3339, cache.CheckedAt); perr == nil && now.Sub(checkedAt) < ttl {
			adv, _ := consumeAdvisoryFromCache(homeDir, &cache, currentVer)
			return UpdateCheckResult{
				Cache:           cache,
				CurrentVersion:  currentVer,
				LatestVersion:   cache.LatestVersion,
				UpdateAvailable: isNewerVersion(cache.LatestVersion, currentVer),
				Advisory:        adv,
				FromCache:       true,
			}, nil
		}
	}

	client := newUpdateCheckHTTPClient(opts.HTTPClient, opts.Timeout)
	releaseURL := firstNonEmptyRT(strings.TrimSpace(opts.ReleaseURL), CoreReleaseLatestURL)
	indexURL, idxURLErr := ResolveOfficialIndexURL(opts.IndexURL, opts.Env)

	anyOK := false
	var errs []error

	if ver, etag, notMod, coreErr := fetchCoreLatestQuiet(client, releaseURL, cache.CoreETag); coreErr != nil {
		errs = append(errs, coreErr)
	} else {
		anyOK = true
		if !notMod && ver != "" {
			cache.LatestVersion = ver
		}
		if etag != "" {
			cache.CoreETag = etag
		}
	}

	if idxURLErr != nil {
		errs = append(errs, idxURLErr)
	} else if etag, updated, notMod, catErr := fetchCatalogETagQuiet(client, indexURL, cache.CatalogETag); catErr != nil {
		errs = append(errs, catErr)
	} else {
		anyOK = true
		if notMod {
			cache.CatalogUpdated = false
		} else {
			cache.CatalogUpdated = updated
		}
		if etag != "" {
			cache.CatalogETag = etag
		}
	}

	if !anyOK && len(errs) > 0 {
		return UpdateCheckResult{
			Cache:           cache,
			CurrentVersion:  currentVer,
			LatestVersion:   cache.LatestVersion,
			UpdateAvailable: isNewerVersion(cache.LatestVersion, currentVer),
			FromCache:       hasCache,
		}, errors.Join(errs...)
	}

	cache.CheckedAt = now.Format(time.RFC3339)
	if werr := WriteUpdateCheckCache(homeDir, cache); werr != nil {
		return UpdateCheckResult{}, werr
	}

	adv, _ := consumeAdvisoryFromCache(homeDir, &cache, currentVer)
	return UpdateCheckResult{
		Cache:           cache,
		CurrentVersion:  currentVer,
		LatestVersion:   cache.LatestVersion,
		UpdateAvailable: isNewerVersion(cache.LatestVersion, currentVer),
		Advisory:        adv,
		FromCache:       false,
	}, nil
}
