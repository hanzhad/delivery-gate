package core_test

import (
	"testing"

	"github.com/hanzhad/delivery-gate/internal/core"
	"github.com/hanzhad/delivery-gate/internal/core/coretest"
)

func TestInMemoryPortFakesSatisfyContracts(t *testing.T) {
	t.Run("forge", func(t *testing.T) {
		coretest.RunForgePortContract(t, func(*testing.T) core.ForgePort {
			return core.NewTestForgeFake()
		})
	})
	t.Run("tracker", func(t *testing.T) {
		coretest.RunTrackerPortContract(t, func(*testing.T) core.TrackerPort {
			return core.NewTestTrackerFake()
		})
	})
	t.Run("workspace", func(t *testing.T) {
		coretest.RunWorkspacePortContract(t, func(*testing.T) core.WorkspacePort {
			return core.NewTestWorkspaceFake()
		})
	})
	t.Run("reviewer", func(t *testing.T) {
		coretest.RunReviewerPortContract(t, func(*testing.T) core.ReviewerPort {
			return core.NewTestReviewerFake()
		})
	})
}
