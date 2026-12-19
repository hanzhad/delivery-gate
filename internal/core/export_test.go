package core

// NewTestForgeFake returns a configured in-memory ForgePort fake for contract verification.
func NewTestForgeFake() ForgePort {
	return &stubLifecycleForge{
		stubStagingForge: stubStagingForge{
			stubForge: stubForge{
				protectedGlobs: []string{".github/workflows/**"},
				actor:          "agent-bot",
			},
			openPRs:        []PRSnapshot{{Repo: "acme/demo", Number: 7, HeadRef: "feat/x", State: "OPEN", HeadSHA: "deadbeef", FilesStatus: "ok"}},
			remoteBranchID: "cafebabe",
		},
		snapshots:    []PRSnapshot{{Repo: "acme/demo", Number: 7, State: "OPEN", HeadSHA: "deadbeef", FilesStatus: "ok"}},
		mergeOut:     MergeOutcome{Merged: true, MergeCommitOID: "feedface"},
		createdPRNum: 42,
	}
}

// NewTestTrackerFake returns a configured in-memory TrackerPort fake for contract verification.
func NewTestTrackerFake() TrackerPort {
	status := TrackerStatusValid
	return &stubTracker{
		id:      "tr",
		options: map[string]any{"repos": []string{"acme/demo"}},
		refs:    []TaskRef{{TrackerKind: "tr", Raw: "#168"}},
		val:     TrackerValidation{Valid: true, Status: &status},
	}
}

// NewTestWorkspaceFake returns a configured in-memory WorkspacePort fake for contract verification.
func NewTestWorkspaceFake() WorkspacePort {
	lease := WorkspaceLease{WorkspaceID: "ws-1", ProjectRoot: "/repo", Holder: "agent", Branch: "feat/x", State: LeaseStateActive}
	return &stubLifecycleWorkspace{
		lease:        lease,
		statusLeases: []WorkspaceLease{lease},
		commits:      []CommitInfo{{SHA: "abc123", Message: "feat: x"}},
	}
}

// NewTestReviewerFake returns a configured in-memory ReviewerPort fake for contract verification.
func NewTestReviewerFake() ReviewerPort {
	return &stubReviewer{
		id:                  "rev",
		priority:            20,
		countsTowardBreaker: true,
		verdict:             ReviewerVerdict{Status: ReviewerStatusClean, Reason: "clean"},
	}
}
