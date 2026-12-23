package server

import (
	"sync"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
	"github.com/hanzhad/delivery-gate/internal/runtime"
)

type upgradeState struct {
	mu              sync.Mutex
	state           string
	stage           string
	message         string
	percent         int
	currentVersion  string
	latestVersion   string
	desktopUpgraded bool
	upgradedApps    []string
	errMsg          string
}

func newUpgradeState(currentVersion string) *upgradeState {
	return &upgradeState{
		state:          "idle",
		currentVersion: currentVersion,
		upgradedApps:   []string{},
	}
}

func (u *upgradeState) snapshotMap() M {
	u.mu.Lock()
	defer u.mu.Unlock()
	apps := make([]string, len(u.upgradedApps))
	copy(apps, u.upgradedApps)
	return M{
		"ok":               true,
		"state":            u.state,
		"stage":            u.stage,
		"message":          u.message,
		"percent":          u.percent,
		"current_version":  u.currentVersion,
		"latest_version":   u.latestVersion,
		"desktop_upgraded": u.desktopUpgraded,
		"upgraded_apps":    apps,
		"error":            u.errMsg,
	}
}

func (u *upgradeState) tryStart(currentVersion string) (started bool, snap M) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.state != "running" {
		u.state = "running"
		u.stage = "checking"
		u.message = "Checking latest release..."
		u.percent = 5
		u.currentVersion = currentVersion
		u.latestVersion = ""
		u.desktopUpgraded = false
		u.upgradedApps = []string{}
		u.errMsg = ""
		started = true
	}
	apps := make([]string, len(u.upgradedApps))
	copy(apps, u.upgradedApps)
	snap = M{
		"ok":               true,
		"state":            u.state,
		"stage":            u.stage,
		"message":          u.message,
		"percent":          u.percent,
		"current_version":  u.currentVersion,
		"latest_version":   u.latestVersion,
		"desktop_upgraded": u.desktopUpgraded,
		"upgraded_apps":    apps,
		"error":            u.errMsg,
	}
	return started, snap
}

func (u *upgradeState) setProgress(stage, msg string, pct int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.state != "running" {
		return
	}
	if pct > u.percent {
		u.percent = pct
	}
	if stage != "" {
		u.stage = stage
	}
	if msg != "" {
		u.message = msg
	}
}

func (u *upgradeState) finish(res runtime.UpgradeResult, err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if res.LatestVersion != "" {
		u.latestVersion = res.LatestVersion
	}
	if err != nil {
		u.state = "error"
		u.errMsg = err.Error()
		u.message = err.Error()
		return
	}
	u.state = "done"
	u.stage = "done"
	u.percent = 100
	u.desktopUpgraded = res.DesktopUpgraded
	if res.UpgradedApps != nil {
		u.upgradedApps = append([]string(nil), res.UpgradedApps...)
	} else {
		u.upgradedApps = []string{}
	}
	u.errMsg = ""
	if res.LatestVersion != "" {
		u.message = "Upgraded to v" + res.LatestVersion + "."
	} else {
		u.message = "Upgrade complete."
	}
}

func (s *Server) handleUpgradeStart() M {
	started, snap := s.upgradeJob.tryStart(s.Version)
	if started {
		go func() {
			res, err := runtime.Upgrade(s.Env.HomeDir, runtime.UpgradeOptions{
				CurrentVersion: s.Version,
				CoreReleaseURL: s.CoreReleaseURL,
				StateDir:       s.Env.StateDir,
				Net:            s.Net,
				ReplaceFn:      s.ReplaceFn,
				OnProgress: func(stage, msg string, pct int) {
					s.upgradeJob.setProgress(stage, msg, pct)
				},
			})
			s.upgradeJob.finish(res, err)
		}()
	}
	out := M{"status": snap}
	for k, v := range snap {
		out[k] = v
	}
	return out
}

func (s *Server) handleAppRelaunch() (M, error) {
	if s.RelaunchFn == nil {
		return nil, core.NewConfigError("UNSUPPORTED", "auto-relaunch requires the desktop app")
	}
	fn := s.RelaunchFn
	go func() {
		time.Sleep(150 * time.Millisecond)
		_ = fn()
	}()
	return M{"ok": true, "relaunching": true}, nil
}