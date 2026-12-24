package repoharden

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/go-github/v88/github"
)

func stuckRevertControl() Control {
	return Control{
		Key: "stuck",
		Detect: func(context.Context, *github.Client, string, string, *github.Repository) DetectResult {
			return DetectResult{Status: StatusCompliant, Prior: "hardened"}
		},
		Apply:         func(context.Context, *github.Client, string, string) error { return nil },
		Revert:        func(context.Context, *github.Client, string, string, string) error { return nil },
		ValidatePrior: func(string) error { return nil },
	}
}

func TestRevertFailsWhenRestoredStateIsNotVerified(t *testing.T) {
	saved := baseline
	t.Cleanup(func() { baseline = saved })
	baseline = []Control{stuckRevertControl()}
	client := mockClient(map[string]string{"GET /repos/me/app": `{"full_name":"me/app","default_branch":"main"}`})
	var remaining []HardenEntry
	_ = captureStdout(t, func() {
		remaining = revertEntries(context.Background(), client, &opts{concurrency: 1},
			[]HardenEntry{{Repo: "me/app", Control: "stuck", Prior: "off", Phase: HardenPhaseApplied}})
	})
	if len(remaining) != 1 {
		t.Fatalf("remaining = %+v, want the entry kept because the revert was not verified", remaining)
	}
}

func TestCmdRevertKeepsUnrevertedEntriesInState(t *testing.T) {
	saved := baseline
	t.Cleanup(func() { baseline = saved })
	baseline = []Control{stuckRevertControl()}
	client := mockClient(map[string]string{
		"GET /user":         `{"login":"tester","id":42}`,
		"GET /repos/me/app": `{"full_name":"me/app","default_branch":"main"}`,
	})
	path := filepath.Join(t.TempDir(), "harden.json")
	if err := saveHardenState(path, testStateScope, []HardenEntry{{Repo: "me/app", Control: "stuck", Prior: "off", Phase: HardenPhaseApplied}}); err != nil {
		t.Fatal(err)
	}
	var err error
	_ = captureStdout(t, func() {
		err = cmdRevert(context.Background(), client, &opts{host: "github.com", stateFile: path, concurrency: 1})
	})
	if err == nil {
		t.Fatal("cmdRevert reported success although the revert could not be verified")
	}
	entries, loadErr := loadHardenState(path, testStateScope)
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if len(entries) != 1 {
		t.Fatalf("state after failed revert = %+v, want the entry kept", entries)
	}
}

func TestSaveStateRequiresStableAccountID(t *testing.T) {
	scope := testStateScope
	scope.AccountID = 0
	if err := saveHardenState(filepath.Join(t.TempDir(), "harden.json"), scope, nil); err == nil {
		t.Fatal("state was saved without a stable account ID")
	}
}

func TestSavedStateIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	path := filepath.Join(t.TempDir(), "harden.json")
	if err := saveHardenState(path, testStateScope, nil); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode = %o, want 600", info.Mode().Perm())
	}
}

func TestActionsAllowlistRevertRestoresDisabledAndSHAPinning(t *testing.T) {
	var calls []recordedCall
	ctl := controlByKey(t, "actions-allowlist")
	prior := `{"enabled":false,"allowed_actions":"all","sha_pinning_required":true}`
	if err := ctl.Revert(context.Background(), recordingClient(&calls), "me", "app", prior); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || !strings.Contains(calls[0].body, `"enabled":false`) || !strings.Contains(calls[0].body, `"sha_pinning_required":true`) {
		t.Fatalf("revert calls = %+v, want enabled=false and sha_pinning_required=true restored", calls)
	}
}

func TestYesFlagRejectedOutsideHarden(t *testing.T) {
	if err := validateCommandInvocation("audit", nil, &opts{yes: true}); err == nil {
		t.Fatal("--yes accepted for audit")
	}
	if err := validateCommandInvocation("harden", nil, &opts{yes: true}); err != nil {
		t.Fatalf("--yes rejected for harden: %v", err)
	}
}

func TestWorkflowPermissionScopesAcceptedByGitHubAreNotInvalid(t *testing.T) {
	for _, scope := range []string{"repository-projects", "artifact-metadata"} {
		if issue := permTooBroad(map[string]any{scope: "read"}); issue != "" {
			t.Errorf("%s: %s", scope, issue)
		}
	}
	if issue := permTooBroad(map[string]any{"made-up": "read"}); issue == "" {
		t.Error("unknown scope accepted")
	}
}

func TestReleaseTagRulesetPatternsCoveringAllTags(t *testing.T) {
	for _, pattern := range []string{"refs/tags/*", "refs/tags/**", "~ALL", "refs/tags/v*"} {
		rs := &github.RepositoryRuleset{Conditions: &github.RepositoryRulesetConditions{RefName: &github.RepositoryRulesetRefConditionParameters{Include: []string{pattern}}}}
		if !rulesetTargetsReleaseTags(rs) {
			t.Errorf("%s not treated as covering release tags", pattern)
		}
	}
}
