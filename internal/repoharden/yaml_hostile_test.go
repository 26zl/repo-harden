package repoharden

import (
	"fmt"
	"strings"
	"testing"
)

func hostileYAMLDocuments() map[string]string {
	var laughs strings.Builder
	laughs.WriteString("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n")
	for i := 1; i < 30; i++ {
		refs := strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*a%d, ", i-1), 10), ", ")
		fmt.Fprintf(&laughs, "a%d: &a%d [%s]\n", i, i, refs)
	}
	return map[string]string{
		"self-referencing anchor": "a: &x [*x]\n",
		"nested mapping cycle":    "jobs: &j\n  build:\n    parent: *j\n",
		"exponential aliases":     laughs.String(),
	}
}

func TestWorkflowUsesActionSurvivesHostileAnchors(t *testing.T) {
	for name, doc := range hostileYAMLDocuments() {
		t.Run(name, func(t *testing.T) {
			if _, err := workflowUsesAction(doc, "github/codeql-action/"); err != nil {
				t.Logf("rejected: %v", err)
			}
		})
	}
}

func TestAnalyzeBitbucketPipelineSurvivesHostileAnchors(t *testing.T) {
	for name, doc := range hostileYAMLDocuments() {
		t.Run(name, func(t *testing.T) {
			if _, err := analyzeBitbucketPipeline(doc); err != nil {
				t.Logf("rejected: %v", err)
			}
		})
	}
}

func TestWorkflowUsesActionFindsActionBehindAlias(t *testing.T) {
	doc := "x: &s\n  uses: github/codeql-action/analyze@v3\njobs:\n  a:\n    steps:\n      - *s\n"
	uses, err := workflowUsesAction(doc, "github/codeql-action/")
	if err != nil || !uses {
		t.Fatalf("uses=%v err=%v", uses, err)
	}
}
