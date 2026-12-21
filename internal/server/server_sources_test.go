package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/runtime"
)

func decodeJSONMap(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("failed to decode JSON response %q: %v", string(raw), err)
	}
	return out
}

func TestStoreSourcesAddRequiresOwnerConfirmation(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)
	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	rec := doJSONReq(t, h, http.MethodPost, "/api/v1/store/sources/add", srv.Token(), map[string]any{
		"url":  "https://example.com/acme/team-apps.git",
		"name": "team-apps",
		"ref":  "main",
	}, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 NEEDS_OWNER without confirm_owner, got %d body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeJSONMap(t, rec.Body.Bytes())
	if ok, _ := resp["ok"].(bool); ok {
		t.Fatalf("expected ok=false, got %+v", resp)
	}
	if resp["code"] != "NEEDS_OWNER" {
		t.Fatalf("expected code=NEEDS_OWNER, got %+v", resp)
	}
}

func TestStoreSourcesAddPersistsAndListsSources(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)
	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	// Add with explicit name and ref.
	rec := doJSONReq(t, h, http.MethodPost, "/api/v1/store/sources/add", srv.Token(), map[string]any{
		"confirm_owner": true,
		"url":           "https://example.com/acme/team-apps.git",
		"name":          "team-apps",
		"ref":           "release",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/store/sources/add failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeJSONMap(t, rec.Body.Bytes())
	if ok, _ := resp["ok"].(bool); !ok {
		t.Fatalf("expected ok=true, got %+v", resp)
	}
	src, _ := resp["source"].(map[string]any)
	if src == nil {
		t.Fatalf("expected source object in response, got %+v", resp)
	}
	if src["name"] != "team-apps" || src["ref"] != "release" {
		t.Fatalf("unexpected source fields: %+v", src)
	}

	// Add with optional name and ref omitted.
	recDefault := doJSONReq(t, h, http.MethodPost, "/api/v1/store/sources/add", srv.Token(), map[string]any{
		"confirm_owner": true,
		"url":           "https://example.com/acme/extra-catalog.git",
	}, nil)
	if recDefault.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/store/sources/add (default name/ref) failed: status=%d body=%s", recDefault.Code, recDefault.Body.String())
	}
	respDefault := decodeJSONMap(t, recDefault.Body.Bytes())
	srcDefault, _ := respDefault["source"].(map[string]any)
	if srcDefault == nil || srcDefault["name"] != "extra-catalog" || srcDefault["ref"] != "main" {
		t.Fatalf("expected inferred name=extra-catalog and ref=main, got %+v", respDefault)
	}

	// Verify persistence on disk in sources.json.
	if _, err := os.Stat(filepath.Join(env.HomeDir, "sources.json")); err != nil {
		t.Fatalf("expected sources.json to exist in home dir: %v", err)
	}

	// Verify GET /api/v1/store/sources lists both added sources.
	listRec := doJSONReq(t, h, http.MethodGet, "/api/v1/store/sources", "", nil, nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/store/sources failed: status=%d body=%s", listRec.Code, listRec.Body.String())
	}
	listResp := decodeJSONMap(t, listRec.Body.Bytes())
	rawSources, _ := listResp["sources"].([]any)
	foundTeam, foundExtra := false, false
	for _, item := range rawSources {
		entry, _ := item.(map[string]any)
		switch entry["name"] {
		case "team-apps":
			if entry["ref"] == "release" {
				foundTeam = true
			}
		case "extra-catalog":
			if entry["ref"] == "main" {
				foundExtra = true
			}
		}
	}
	if !foundTeam || !foundExtra {
		t.Fatalf("expected both added sources in GET /api/v1/store/sources, got %+v", rawSources)
	}
}

func TestStoreSourcesRemoveRequiresOwnerAndDeletesSource(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)
	if _, err := runtime.AddSource(env.HomeDir, "https://example.com/acme/team-apps.git", "team-apps", "main"); err != nil {
		t.Fatalf("seed AddSource failed: %v", err)
	}
	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	// Without confirm_owner -> 403 NEEDS_OWNER.
	denyRec := doJSONReq(t, h, http.MethodPost, "/api/v1/store/sources/remove", srv.Token(), map[string]any{
		"name": "team-apps",
	}, nil)
	if denyRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 NEEDS_OWNER without confirm_owner, got %d body=%s", denyRec.Code, denyRec.Body.String())
	}
	denyResp := decodeJSONMap(t, denyRec.Body.Bytes())
	if denyResp["code"] != "NEEDS_OWNER" {
		t.Fatalf("expected code=NEEDS_OWNER, got %+v", denyResp)
	}

	// With confirm_owner: true -> 200 OK with ok: true and removed: "team-apps".
	okRec := doJSONReq(t, h, http.MethodPost, "/api/v1/store/sources/remove", srv.Token(), map[string]any{
		"confirm_owner": true,
		"name":          "team-apps",
	}, nil)
	if okRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/store/sources/remove failed: status=%d body=%s", okRec.Code, okRec.Body.String())
	}
	okResp := decodeJSONMap(t, okRec.Body.Bytes())
	if ok, _ := okResp["ok"].(bool); !ok || okResp["removed"] != "team-apps" {
		t.Fatalf("expected ok=true and removed=team-apps, got %+v", okResp)
	}

	// Confirm the source is no longer listed.
	listRec := doJSONReq(t, h, http.MethodGet, "/api/v1/store/sources", "", nil, nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/store/sources failed: status=%d body=%s", listRec.Code, listRec.Body.String())
	}
	listResp := decodeJSONMap(t, listRec.Body.Bytes())
	rawSources, _ := listResp["sources"].([]any)
	for _, item := range rawSources {
		entry, _ := item.(map[string]any)
		if entry["name"] == "team-apps" {
			t.Fatalf("expected team-apps to be removed from sources list, got %+v", rawSources)
		}
	}
}

func TestStoreSourcesAddAndRemoveValidationErrors(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)
	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	// Empty URL on add -> non-200 validation error (not unknown endpoint 404).
	emptyURLRec := doJSONReq(t, h, http.MethodPost, "/api/v1/store/sources/add", srv.Token(), map[string]any{
		"confirm_owner": true,
		"url":           "",
	}, nil)
	if emptyURLRec.Code == http.StatusOK || emptyURLRec.Code == http.StatusNotFound {
		t.Fatalf("expected non-200/non-404 validation error for empty URL on add, got %d body=%s", emptyURLRec.Code, emptyURLRec.Body.String())
	}
	emptyURLResp := decodeJSONMap(t, emptyURLRec.Body.Bytes())
	if ok, _ := emptyURLResp["ok"].(bool); ok || emptyURLResp["code"] == "NOT_FOUND" {
		t.Fatalf("expected ok=false and validation error code for empty URL, got %+v", emptyURLResp)
	}

	// Invalid URL scheme on add -> non-200 validation error (not unknown endpoint 404).
	badURLRec := doJSONReq(t, h, http.MethodPost, "/api/v1/store/sources/add", srv.Token(), map[string]any{
		"confirm_owner": true,
		"url":           "http://insecure.example/acme/repo.git",
	}, nil)
	if badURLRec.Code == http.StatusOK || badURLRec.Code == http.StatusNotFound {
		t.Fatalf("expected non-200/non-404 validation error for invalid URL on add, got %d body=%s", badURLRec.Code, badURLRec.Body.String())
	}
	badURLResp := decodeJSONMap(t, badURLRec.Body.Bytes())
	if ok, _ := badURLResp["ok"].(bool); ok || badURLResp["code"] == "NOT_FOUND" {
		t.Fatalf("expected ok=false and validation error code for invalid URL, got %+v", badURLResp)
	}

	// Unknown name on remove -> 404 NOT_FOUND from RemoveSource.
	unknownRec := doJSONReq(t, h, http.MethodPost, "/api/v1/store/sources/remove", srv.Token(), map[string]any{
		"confirm_owner": true,
		"name":          "does-not-exist",
	}, nil)
	if unknownRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown source on remove, got %d body=%s", unknownRec.Code, unknownRec.Body.String())
	}
	unknownResp := decodeJSONMap(t, unknownRec.Body.Bytes())
	unknownErr, _ := unknownResp["error"].(string)
	if ok, _ := unknownResp["ok"].(bool); ok || unknownResp["code"] != "NOT_FOUND" || !strings.Contains(unknownErr, "unknown source:") {
		t.Fatalf("expected ok=false, code=NOT_FOUND, and unknown source error, got %+v", unknownResp)
	}

	// Empty name on remove -> non-200 error from RemoveSource.
	emptyNameRec := doJSONReq(t, h, http.MethodPost, "/api/v1/store/sources/remove", srv.Token(), map[string]any{
		"confirm_owner": true,
		"name":          "",
	}, nil)
	if emptyNameRec.Code == http.StatusOK {
		t.Fatalf("expected non-200 for empty name on remove, got 200 body=%s", emptyNameRec.Body.String())
	}
	emptyNameResp := decodeJSONMap(t, emptyNameRec.Body.Bytes())
	emptyNameErr, _ := emptyNameResp["error"].(string)
	if ok, _ := emptyNameResp["ok"].(bool); ok || !strings.Contains(emptyNameErr, "unknown source:") {
		t.Fatalf("expected ok=false and unknown source error for empty name, got %+v", emptyNameResp)
	}
}
