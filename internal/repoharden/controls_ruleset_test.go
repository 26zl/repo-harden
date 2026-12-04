package repoharden

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-github/v88/github"
)

// fakeRulesetAPI answers like api.github.com: it reports an empty bypass_actors list, fills in every
// pull_request parameter including all three merge methods, and moves updated_at on each write.
type fakeRulesetAPI struct {
	nextID    int64
	writes    int
	mutations []string
	rulesets  map[int64]map[string]any
}

func newFakeRulesetAPI(t *testing.T, seeds ...string) *fakeRulesetAPI {
	t.Helper()
	api := &fakeRulesetAPI{rulesets: map[int64]map[string]any{}}
	for _, seed := range seeds {
		api.nextID++
		if err := api.write(api.nextID, []byte(seed)); err != nil {
			t.Fatal(err)
		}
	}
	return api
}

func (f *fakeRulesetAPI) write(id int64, body []byte) error {
	var sent map[string]any
	if err := json.Unmarshal(body, &sent); err != nil {
		return err
	}
	f.writes++
	now := time.Date(2026, 1, 1, 0, 0, f.writes, 0, time.UTC).Format(time.RFC3339)
	ruleset, exists := f.rulesets[id]
	if !exists {
		ruleset = map[string]any{
			"id": id, "node_id": fmt.Sprintf("RRS_%d", id), "created_at": now,
			"source_type": "Repository", "source": "me/app", "current_user_can_bypass": "never",
			"bypass_actors": []any{}, "rules": []any{},
		}
	}
	for _, key := range []string{"name", "target", "enforcement", "conditions", "rules", "bypass_actors"} {
		if value, ok := sent[key]; ok {
			ruleset[key] = value
		}
	}
	for _, r := range ruleset["rules"].([]any) {
		rule := r.(map[string]any)
		if rule["type"] != "pull_request" {
			continue
		}
		parameters, _ := rule["parameters"].(map[string]any)
		if parameters == nil {
			parameters = map[string]any{}
			rule["parameters"] = parameters
		}
		for key, value := range map[string]any{
			"allowed_merge_methods":             []any{"merge", "squash", "rebase"},
			"dismiss_stale_reviews_on_push":     false,
			"require_code_owner_review":         false,
			"require_last_push_approval":        false,
			"required_approving_review_count":   0,
			"required_review_thread_resolution": false,
			"required_reviewers":                []any{},
		} {
			if _, ok := parameters[key]; !ok {
				parameters[key] = value
			}
		}
	}
	ruleset["updated_at"] = now
	f.rulesets[id] = ruleset
	return nil
}

func (f *fakeRulesetAPI) ids() []int64 {
	ids := make([]int64, 0, len(f.rulesets))
	for id := range f.rulesets {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

// policy renders what a revert must restore, leaving out the server-managed metadata.
func (f *fakeRulesetAPI) policy(t *testing.T) string {
	t.Helper()
	var out []map[string]any
	for _, id := range f.ids() {
		ruleset := f.rulesets[id]
		rules := append([]any(nil), ruleset["rules"].([]any)...)
		sort.Slice(rules, func(i, j int) bool {
			return rules[i].(map[string]any)["type"].(string) < rules[j].(map[string]any)["type"].(string)
		})
		out = append(out, map[string]any{
			"name": ruleset["name"], "target": ruleset["target"], "enforcement": ruleset["enforcement"],
			"conditions": ruleset["conditions"], "bypass_actors": ruleset["bypass_actors"], "rules": rules,
		})
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (f *fakeRulesetAPI) client() *github.Client {
	respond := func(req *http.Request, v any) (*http.Response, error) {
		b, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		resp := jsonResponse(string(b))
		resp.Request = req
		return resp, nil
	}
	return mustClient(&http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		const collection = "/repos/me/app/rulesets"
		notFound := &http.Response{StatusCode: http.StatusNotFound, Header: make(http.Header), Body: http.NoBody, Request: req}
		var body []byte
		if req.Body != nil {
			body, _ = io.ReadAll(req.Body)
		}
		switch {
		case req.Method == http.MethodGet && req.URL.Path == "/repos/me/app":
			return respond(req, map[string]any{"full_name": "me/app", "default_branch": "main"})
		case req.Method == http.MethodGet && req.URL.Path == collection:
			summaries := []map[string]any{}
			for _, id := range f.ids() {
				ruleset := f.rulesets[id]
				summaries = append(summaries, map[string]any{
					"id": id, "name": ruleset["name"], "target": ruleset["target"], "enforcement": ruleset["enforcement"],
				})
			}
			return respond(req, summaries)
		case req.Method == http.MethodPost && req.URL.Path == collection:
			f.nextID++
			f.mutations = append(f.mutations, "POST")
			if err := f.write(f.nextID, body); err != nil {
				return nil, err
			}
			return respond(req, f.rulesets[f.nextID])
		}
		id, err := strconv.ParseInt(strings.TrimPrefix(req.URL.Path, collection+"/"), 10, 64)
		if err != nil || f.rulesets[id] == nil {
			return notFound, nil
		}
		switch req.Method {
		case http.MethodGet:
			return respond(req, f.rulesets[id])
		case http.MethodPut:
			f.mutations = append(f.mutations, "PUT")
			if err := f.write(id, body); err != nil {
				return nil, err
			}
			return respond(req, f.rulesets[id])
		case http.MethodDelete:
			f.mutations = append(f.mutations, "DELETE")
			delete(f.rulesets, id)
			return &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: http.NoBody, Request: req}, nil
		}
		return notFound, nil
	})})
}

func hardenBranchProtection(t *testing.T, api *fakeRulesetAPI) []HardenEntry {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	recorder := newHardenRecorder(path, testStateScope, nil)
	repos := []*github.Repository{{FullName: github.Ptr("me/app"), DefaultBranch: github.Ptr("main")}}
	applied, _, failed, err := collectHarden(context.Background(), api.client(), &opts{concurrency: 1, only: "branch-protection"}, repos, recorder)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := loadHardenState(path, testStateScope)
	if err != nil {
		t.Fatal(err)
	}
	if applied != 1 || failed != 0 || len(entries) != 1 || entries[0].Phase != HardenPhaseApplied {
		t.Fatalf("applied=%d failed=%d state=%+v, want one verified applied entry", applied, failed, entries)
	}
	return entries
}

func TestBranchProtectionHardenAndRevertRestoreAPIShapedRulesets(t *testing.T) {
	conditions := `"conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}}`
	cases := []struct {
		name          string
		seeds         []string
		wantMutations string
	}{
		{"no ruleset", nil, "POST DELETE"},
		{
			"same-name ruleset without a pull request rule",
			[]string{`{"name":"` + controlRulesetName + `","target":"branch","enforcement":"active",` + conditions + `,"rules":[{"type":"deletion"},{"type":"non_fast_forward"}]}`},
			"PUT PUT",
		},
		{
			"disabled same-name ruleset on another branch",
			[]string{`{"name":"` + controlRulesetName + `","target":"branch","enforcement":"disabled","conditions":{"ref_name":{"include":["refs/heads/release/*"],"exclude":[]}},"rules":[{"type":"pull_request","parameters":{"required_approving_review_count":1,"allowed_merge_methods":["squash","rebase"]}},{"type":"required_signatures"}]}`},
			"PUT PUT",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := newFakeRulesetAPI(t, tc.seeds...)
			before := api.policy(t)
			entries := hardenBranchProtection(t, api)
			if api.policy(t) == before {
				t.Fatal("harden did not change the ruleset")
			}
			remaining := revertEntries(context.Background(), api.client(), &opts{concurrency: 1}, entries)
			if len(remaining) != 0 {
				t.Fatalf("revert left state behind: %+v", remaining)
			}
			if after := api.policy(t); after != before {
				t.Fatalf("revert did not restore the prior ruleset:\n got %s\nwant %s", after, before)
			}
			if got := strings.Join(api.mutations, " "); got != tc.wantMutations {
				t.Fatalf("mutations = %q, want %q", got, tc.wantMutations)
			}
		})
	}
}

func TestBranchProtectionRevertRefusesDriftOnAPIShapedRuleset(t *testing.T) {
	drifts := map[string]func(ruleset map[string]any){
		"merge methods restricted": func(ruleset map[string]any) {
			for _, r := range ruleset["rules"].([]any) {
				if rule := r.(map[string]any); rule["type"] == "pull_request" {
					rule["parameters"].(map[string]any)["allowed_merge_methods"] = []any{"squash"}
				}
			}
		},
		"bypass actor added": func(ruleset map[string]any) {
			ruleset["bypass_actors"] = []any{map[string]any{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}}
		},
		"rule added": func(ruleset map[string]any) {
			ruleset["rules"] = append(ruleset["rules"].([]any), map[string]any{"type": "required_signatures"})
		},
	}
	for name, drift := range drifts {
		t.Run(name, func(t *testing.T) {
			api := newFakeRulesetAPI(t)
			entries := hardenBranchProtection(t, api)
			drift(api.rulesets[api.ids()[0]])
			drifted := api.policy(t)
			remaining := revertEntries(context.Background(), api.client(), &opts{concurrency: 1}, entries)
			if len(remaining) != 1 {
				t.Fatalf("drifted entry must stay in state, got %+v", remaining)
			}
			if got := strings.Join(api.mutations, " "); got != "POST" || api.policy(t) != drifted {
				t.Fatalf("revert wrote over drift: mutations=%q", got)
			}
		})
	}
}

func TestRulesetMatchesManagedSpecAcceptsAPIShapedRuleset(t *testing.T) {
	api := newFakeRulesetAPI(t)
	hardenBranchProtection(t, api)
	id := api.ids()[0]
	read := func() *github.RepositoryRuleset {
		t.Helper()
		full, _, err := api.client().Repositories.GetRuleset(context.Background(), "me", "app", id, false)
		if err != nil {
			t.Fatal(err)
		}
		return full
	}
	if !rulesetMatchesManagedSpec(read()) {
		t.Fatal("the ruleset harden created must match the managed spec when read back")
	}
	for _, r := range api.rulesets[id]["rules"].([]any) {
		if rule := r.(map[string]any); rule["type"] == "pull_request" {
			rule["parameters"].(map[string]any)["allowed_merge_methods"] = []any{"squash"}
		}
	}
	if rulesetMatchesManagedSpec(read()) {
		t.Fatal("restricted merge methods are not part of the managed spec and must not match")
	}
}
