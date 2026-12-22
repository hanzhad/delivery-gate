package server

import (
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/hanzhad/delivery-gate/internal/core"
	"github.com/hanzhad/delivery-gate/internal/runtime"
)

var dotenvKeyRe = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

func (s *Server) handleProjectEnvPut(r *http.Request, kp runtime.KnownProject, lock M) (any, error) {
	body, err := decodeBody(r, true)
	if err != nil {
		return nil, err
	}
	setMap, unsetKeys, err := parseDotenvMutationBody(body)
	if err != nil {
		return nil, err
	}
	if _, err := runtime.UpdateEnvFile(filepath.Join(kp.ProjectRoot, ".delivery-gate", ".env"), setMap, unsetKeys, true); err != nil {
		return nil, err
	}
	return s.handleProjectEnvGet(kp, lock)
}

func parseDotenvMutationBody(body M) (map[string]string, []string, error) {
	setMap := map[string]string{}
	if rawSet, hasSet := body["set"]; hasSet && rawSet != nil {
		m, ok := rawSet.(map[string]any)
		if !ok {
			return nil, nil, core.NewConfigError("INVALID_ARGS", "set must be an object")
		}
		for k, rawVal := range m {
			if !dotenvKeyRe.MatchString(k) {
				return nil, nil, core.NewConfigError("INVALID_ARGS", fmt.Sprintf("invalid env key: %q", k))
			}
			val, ok := rawVal.(string)
			if !ok {
				return nil, nil, core.NewConfigError("INVALID_ARGS", fmt.Sprintf("value for key %s must be a string", k))
			}
			if strings.ContainsAny(val, "\r\n\x00") {
				return nil, nil, core.NewConfigError("INVALID_ARGS", fmt.Sprintf("value for key %s must not contain newlines or NUL", k))
			}
			setMap[k] = val
		}
	}

	unsetKeys := []string{}
	if rawUnset, hasUnset := body["unset"]; hasUnset && rawUnset != nil {
		arr, ok := rawUnset.([]any)
		if !ok {
			return nil, nil, core.NewConfigError("INVALID_ARGS", "unset must be an array of strings")
		}
		for _, item := range arr {
			k, ok := item.(string)
			if !ok || !dotenvKeyRe.MatchString(k) {
				return nil, nil, core.NewConfigError("INVALID_ARGS", fmt.Sprintf("invalid unset key: %v", item))
			}
			unsetKeys = append(unsetKeys, k)
		}
	}

	return setMap, unsetKeys, nil
}

func (s *Server) handleGlobalEnvGet() (any, error) {
	if err := runtime.VerifyHomeEnv(s.Env.HomeDir); err != nil {
		return nil, err
	}
	exists, keys, err := runtime.ListEnvFileKeys(filepath.Join(s.Env.HomeDir, ".env"))
	if err != nil {
		return nil, err
	}
	lock, _ := runtime.ReadAppsLock(s.Env.HomeDir)
	_, cfg, _ := runtime.ResolveGlobalConfig(s.Env.HomeDir, lock)
	appKeys, err := s.collectAppEnvStatus(cfg, lock, "", true)
	return M{"ok": true, "scope": "global", "exists": exists, "keys": keys, "app_keys": appKeys}, err
}

func (s *Server) handleGlobalEnvPut(r *http.Request) (any, error) {
	body, err := decodeBody(r, true)
	if err != nil {
		return nil, err
	}
	setMap, unsetKeys, err := parseDotenvMutationBody(body)
	if err != nil {
		return nil, err
	}
	if err := runtime.VerifyHomeEnv(s.Env.HomeDir); err != nil {
		return nil, err
	}
	if _, err := runtime.UpdateEnvFile(filepath.Join(s.Env.HomeDir, ".env"), setMap, unsetKeys, false); err != nil {
		return nil, err
	}
	return s.handleGlobalEnvGet()
}

func (s *Server) handleProjectEnvGet(kp runtime.KnownProject, lock M) (any, error) {
	exists, keys, err := runtime.ListEnvFileKeys(filepath.Join(kp.ProjectRoot, ".delivery-gate", ".env"))
	if err != nil {
		return nil, err
	}
	appKeys := []runtime.EnvKeyStatus{}
	if cfg, cfgErr := core.LoadConfig(kp.ProjectRoot, s.parseOpts(lock)); cfgErr == nil {
		if appKeys, err = s.collectAppEnvStatus(cfg, lock, kp.ProjectRoot, false); err != nil {
			return nil, err
		}
	}
	return M{"ok": true, "scope": "project", "exists": exists, "keys": keys, "app_keys": appKeys}, nil
}

func (s *Server) collectAppEnvStatus(cfg core.ProjectConfig, lock M, projectRoot string, isGlobal bool) ([]runtime.EnvKeyStatus, error) {
	appKeys, seen := []runtime.EnvKeyStatus{}, map[string]bool{}
	for _, b := range cfg.Apps {
		if !b.Enabled || seen[b.App] {
			continue
		}
		seen[b.App] = true
		mf, mErr := runtime.LoadVerifiedAppManifest(s.Env.HomeDir, b.App, lock)
		if mErr != nil {
			continue
		}
		var st []runtime.EnvKeyStatus
		var err error
		if isGlobal {
			st, _, err = runtime.InspectGlobalAppEnv(s.Env.HomeDir, b.App, strSl(mf["env_allowlist"]), strSl(mf["env_prefixes"]), nil)
		} else {
			st, _, err = runtime.InspectProjectAppEnv(projectRoot, b.App, strSl(mf["env_allowlist"]), strSl(mf["env_prefixes"]), nil)
		}
		if err != nil {
			return nil, err
		}
		appKeys = append(appKeys, st...)
	}
	sortEnvKeyStatuses(appKeys)
	return appKeys, nil
}

func (s *Server) toggleEnvWarnings(name, projectRoot string, lock M, isGlobal bool) ([]string, []string) {
	if mf, err := runtime.LoadVerifiedAppManifest(s.Env.HomeDir, name, lock); err == nil {
		var missing []string
		if isGlobal {
			_, missing, err = runtime.InspectGlobalAppEnv(s.Env.HomeDir, name, strSl(mf["env_allowlist"]), strSl(mf["env_prefixes"]), nil)
		} else {
			_, missing, err = runtime.InspectProjectAppEnv(projectRoot, name, strSl(mf["env_allowlist"]), strSl(mf["env_prefixes"]), nil)
		}
		if err == nil && len(missing) > 0 {
			return missing, []string{fmt.Sprintf("app %s is missing required env keys: %s", name, strings.Join(missing, ", "))}
		}
	}
	return []string{}, []string{}
}

func sortEnvKeyStatuses(items []runtime.EnvKeyStatus) {
	slices.SortFunc(items, func(a, b runtime.EnvKeyStatus) int {
		if c := strings.Compare(a.App, b.App); c != 0 {
			return c
		}
		return strings.Compare(a.Key, b.Key)
	})
}
