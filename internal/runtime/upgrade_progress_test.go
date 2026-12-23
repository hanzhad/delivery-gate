package runtime

import (
	"os"
	"path/filepath"
	"testing"
)

type upgradeProgressEvent struct {
	stage   string
	message string
	percent int
}

func TestUpgradeReportsMonotonicProgressAndDesktopUpgraded(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	desktopDir := filepath.Join(tmp, "desktop")
	t.Cleanup(func() {
		_ = ClearReadonlyTree(home)
		_ = ClearReadonlyTree(desktopDir)
	})

	if err := os.MkdirAll(desktopDir, 0o700); err != nil {
		t.Fatalf("mkdir desktopDir: %v", err)
	}
	desktopBin := filepath.Join(desktopDir, "delivery-gate-desktop.exe")
	if err := os.WriteFile(desktopBin, []byte("old-desktop-binary"), 0o700); err != nil {
		t.Fatalf("write old desktop binary: %v", err)
	}

	plat := CurrentPlatform("", "")
	cliArchive := "delivery-gate-" + plat + ".zip"
	desktopArchive := "delivery-gate-desktop-windows-amd64.zip"
	cliBinName := testCLIBinName()

	srv := newMockReleaseServer(t, "v3.1.0", map[string][]byte{
		cliArchive:     buildTestZipArchive(t, map[string][]byte{cliBinName: []byte("new-cli-binary")}),
		desktopArchive: buildTestZipArchive(t, map[string][]byte{"delivery-gate-desktop.exe": []byte("new-desktop-binary")}),
	}, "")

	var events []upgradeProgressEvent
	res, err := Upgrade(home, UpgradeOptions{
		CurrentVersion: "3.0.0",
		CoreReleaseURL: srv.server.URL + "/latest",
		DesktopBinPath: desktopBin,
		Net:            emptyOfficialNet(),
		OnProgress: func(stage, message string, percent int) {
			events = append(events, upgradeProgressEvent{stage: stage, message: message, percent: percent})
		},
	})
	if err != nil || !res.OK {
		t.Fatalf("Upgrade = (%#v, %v), want OK", res, err)
	}
	if !res.DesktopUpgraded {
		t.Fatalf("UpgradeResult.DesktopUpgraded = false, want true when desktop binary is replaced")
	}
	if len(events) < 2 {
		t.Fatalf("progress events count = %d, want >= 2; events=%+v", len(events), events)
	}
	prev := -1
	for i, ev := range events {
		if ev.stage == "" {
			t.Errorf("events[%d].stage is empty", i)
		}
		if ev.percent < 0 || ev.percent > 100 {
			t.Errorf("events[%d].percent = %d, want in [0, 100]", i, ev.percent)
		}
		if ev.percent < prev {
			t.Errorf("events[%d].percent = %d decreased from %d (must be monotonically non-decreasing)", i, ev.percent, prev)
		}
		prev = ev.percent
	}
	if events[len(events)-1].percent <= events[0].percent {
		t.Errorf("progress percent did not increase from %d to %d", events[0].percent, events[len(events)-1].percent)
	}
	last := events[len(events)-1]
	if last.percent != 100 || last.stage != "done" {
		t.Fatalf("final progress event = %+v, want stage=\"done\" and percent=100", last)
	}
}

func TestUpgradeDesktopUpgradedFalseWhenDesktopAbsent(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	plat := CurrentPlatform("", "")
	cliArchive := "delivery-gate-" + plat + ".zip"
	cliBinName := testCLIBinName()

	srv := newMockReleaseServer(t, "v3.1.0", map[string][]byte{
		cliArchive: buildTestZipArchive(t, map[string][]byte{cliBinName: []byte("new-cli-binary")}),
	}, "")

	var last upgradeProgressEvent
	var count int
	res, err := Upgrade(home, UpgradeOptions{
		CurrentVersion: "3.0.0",
		CoreReleaseURL: srv.server.URL + "/latest",
		DesktopBinPath: filepath.Join(tmp, "missing", "delivery-gate-desktop.exe"),
		Net:            emptyOfficialNet(),
		OnProgress: func(stage, message string, percent int) {
			count++
			last = upgradeProgressEvent{stage: stage, message: message, percent: percent}
		},
	})
	if err != nil || !res.OK {
		t.Fatalf("Upgrade = (%#v, %v), want OK", res, err)
	}
	if res.DesktopUpgraded {
		t.Fatalf("UpgradeResult.DesktopUpgraded = true, want false when desktop binary is absent")
	}
	if count == 0 || last.percent != 100 || last.stage != "done" {
		t.Fatalf("final progress event = %+v (count=%d), want stage=\"done\" and percent=100", last, count)
	}
}
