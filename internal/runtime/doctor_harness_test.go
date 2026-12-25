package runtime

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoctorSurfacesGlobalHarnessStatusWarnings(t *testing.T) {
	cases := []struct {
		name       string
		statusJSON string
		wantMatch  string
	}{
		{
			name:       "shadowed by system path",
			statusJSON: `{"installed":true,"status":"SHADOWED_BY_SYSTEM_PATH","issues":["SHADOWED_BY_SYSTEM_PATH"],"remediation":"Move shim directory earlier in PATH"}`,
			wantMatch:  "SHADOWED_BY_SYSTEM_PATH",
		},
		{
			name:       "shims stale",
			statusJSON: `{"installed":true,"status":"SHIMS_STALE","issues":["SHIMS_STALE"],"remediation":"Run delivery-gate harness install --harness dg1-harness"}`,
			wantMatch:  "SHIMS_STALE",
		},
		{
			name:       "not installed",
			statusJSON: `{"installed":false,"remediation":"Run delivery-gate harness install --harness dg1-harness"}`,
			wantMatch:  "not installed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			homeDir := t.TempDir()
			t.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })
			t.Setenv("DG_DG1_HARNESS_HELPER", "1")
			t.Setenv("DG_DG1_HARNESS_STATUS_JSON", tc.statusJSON)

			lockApps := map[string]any{
				"dg1-harness": installDG1HarnessApp(t, homeDir, "dg1-harness", []string{"global"}),
			}
			writeTestLockfile(t, homeDir, lockApps)

			globalCfg := map[string]any{
				"version": 4,
				"apps": map[string]any{
					"dg1-harness": map[string]any{"enabled": true},
				},
			}
			rawCfg, err := json.MarshalIndent(globalCfg, "", "  ")
			if err != nil {
				t.Fatalf("marshal global config: %v", err)
			}
			if err := os.WriteFile(filepath.Join(homeDir, "config.json"), rawCfg, 0o600); err != nil {
				t.Fatalf("write global config: %v", err)
			}

			res := Doctor(homeDir)
			var foundWarn bool
			var foundCheck bool
			for _, a := range res.Actions {
				if a.Severity != "warn" {
					continue
				}
				combined := strings.ToLower(a.ID + " " + a.Message + " " + a.Command)
				if strings.Contains(combined, strings.ToLower(tc.wantMatch)) || (tc.wantMatch == "not installed" && strings.Contains(combined, "installed")) {
					foundWarn = true
				}
			}
			for _, c := range res.Checks {
				if c.OK {
					continue
				}
				combined := strings.ToLower(c.ID + " " + c.Message)
				if strings.Contains(combined, strings.ToLower(tc.wantMatch)) || (tc.wantMatch == "not installed" && strings.Contains(combined, "installed")) {
					foundCheck = true
				}
			}
			if !foundCheck || !foundWarn {
				t.Fatalf("Doctor() checks=%+v actions=%+v, want failing check and warn action mentioning %q", res.Checks, res.Actions, tc.wantMatch)
			}
		})
	}
}
