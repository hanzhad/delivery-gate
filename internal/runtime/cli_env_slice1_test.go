package runtime

import (
	"testing"
)

func TestScrubAppEnvSetsGuardedAndRejectsBypassAllowlist(t *testing.T) {
	t.Run("unconditionally_sets_DELIVERY_GATE_GUARDED", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			env  map[string]string
		}{
			{"absent", map[string]string{"PATH": "/usr/bin"}},
			{"forced_zero", map[string]string{"PATH": "/usr/bin", "DELIVERY_GATE_GUARDED": "0"}},
			{"empty", map[string]string{"PATH": "/usr/bin", "DELIVERY_GATE_GUARDED": ""}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got, err := ScrubAppEnv(tc.env, ScrubAppEnvOptions{})
				if err != nil {
					t.Fatalf("ScrubAppEnv(%s) error: %v", tc.name, err)
				}
				if got["DELIVERY_GATE_GUARDED"] != "1" {
					t.Errorf("DELIVERY_GATE_GUARDED = %q, want \"1\"", got["DELIVERY_GATE_GUARDED"])
				}
			})
		}
	})

	t.Run("strips_DELIVERY_GATE_BYPASS_from_child_env", func(t *testing.T) {
		got, err := ScrubAppEnv(map[string]string{
			"PATH":                 "/usr/bin",
			"DELIVERY_GATE_BYPASS": "1",
		}, ScrubAppEnvOptions{})
		if err != nil {
			t.Fatalf("ScrubAppEnv error: %v", err)
		}
		if _, exists := got["DELIVERY_GATE_BYPASS"]; exists {
			t.Errorf("DELIVERY_GATE_BYPASS leaked into scrubbed env: %#v", got)
		}
		if got["DELIVERY_GATE_GUARDED"] != "1" {
			t.Errorf("DELIVERY_GATE_GUARDED = %q, want \"1\"", got["DELIVERY_GATE_GUARDED"])
		}
	})

	t.Run("rejects_protected_keys_in_env_allowlist", func(t *testing.T) {
		for _, key := range []string{
			"DELIVERY_GATE_BYPASS",
			"delivery_gate_bypass",
			"DELIVERY_GATE_GUARDED",
			"delivery_gate_guarded",
		} {
			_, err := ScrubAppEnv(map[string]string{"PATH": "/usr/bin"}, ScrubAppEnvOptions{
				EnvAllowlist: []string{key},
			})
			assertCliEnvTrustCode(t, err, "TRUST_ERROR")
		}
	})

	t.Run("rejects_protected_prefixes_in_env_prefixes", func(t *testing.T) {
		for _, pfx := range []string{
			"DELIVERY_GATE_BYPASS",
			"DELIVERY_GATE_GUARDED",
			"DELIVERY_GATE_",
			"delivery_gate_",
		} {
			_, err := ScrubAppEnv(map[string]string{"PATH": "/usr/bin"}, ScrubAppEnvOptions{
				EnvPrefixes: []string{pfx},
			})
			assertCliEnvTrustCode(t, err, "TRUST_ERROR")
		}
	})
}
