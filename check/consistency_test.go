package check

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRemediationConsistencyTable(t *testing.T) {
	testCases := []struct {
		desc                 string
		yaml                 string
		expectedStatus       Satisfiability
		expectedInconsistent int
	}{
		{
			desc: "remediation makes the detection condition pass",
			yaml: `
---
type: "master"
groups:
- id: G1
  checks:
  - id: G1/C1
    audit: "ps -ef | grep kube-apiserver"
    tests:
      test_items:
      - flag: "--anonymous-auth"
        compare:
          op: eq
          value: false
    remediation: |
      Set --anonymous-auth=false in the API server manifest.
`,
			expectedStatus:       Satisfiable,
			expectedInconsistent: 0,
		},
		{
			desc: "remediation action is missing",
			yaml: `
---
type: "master"
groups:
- id: G1
  checks:
  - id: G1/C1
    audit: "ps -ef | grep kube-apiserver"
    tests:
      test_items:
      - flag: "--anonymous-auth"
        compare:
          op: eq
          value: false
`,
			expectedStatus:       MissingRemediation,
			expectedInconsistent: 1,
		},
		{
			desc: "condition still fails after applying remediation",
			yaml: `
---
type: "master"
groups:
- id: G1
  checks:
  - id: G1/C1
    audit: "ps -ef | grep kube-apiserver"
    tests:
      test_items:
      - flag: "--anonymous-auth"
        compare:
          op: eq
          value: false
    remediation: |
      Set --anonymous-auth=true in the API server manifest.
`,
			expectedStatus:       Unsatisfiable,
			expectedInconsistent: 1,
		},
		{
			desc: "condition depends on an external service",
			yaml: `
---
type: "master"
groups:
- id: G1
  checks:
  - id: G1/C1
    audit: "curl -sS https://example.com/health"
    tests:
      test_items:
      - flag: "healthy"
    remediation: |
      Set healthy=true in the external service.
`,
			expectedStatus:       ExternalDependency,
			expectedInconsistent: 0,
		},
		{
			desc: "multiple remediation suggestions are alternatives",
			yaml: `
---
type: "master"
groups:
- id: G1
  checks:
  - id: G1/C1
    audit: "ps -ef | grep kube-apiserver"
    tests:
      test_items:
      - flag: "--anonymous-auth"
        compare:
          op: eq
          value: false
    remediation: |
      Option 1: set --anonymous-auth=true
      Option 2: set --anonymous-auth=false
`,
			expectedStatus:       Satisfiable,
			expectedInconsistent: 0,
		},
		{
			desc: "remediation can be a list of suggestions",
			yaml: `
---
type: "master"
groups:
- id: G1
  checks:
  - id: G1/C1
    audit: "stat -c permissions=%a /etc/kubernetes/manifests/kube-apiserver.yaml"
    tests:
      test_items:
      - flag: "permissions"
        compare:
          op: bitmask
          value: "644"
    remediation:
      - "Run: chmod 600 /etc/kubernetes/manifests/kube-apiserver.yaml"
      - "Better: chmod 644 /etc/kubernetes/manifests/kube-apiserver.yaml"
`,
			expectedStatus:       Satisfiable,
			expectedInconsistent: 0,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.desc, func(t *testing.T) {
			controls, err := NewControls(MASTER, []byte(testCase.yaml), "")
			require.NoError(t, err)
			require.NotNil(t, controls.ConsistencyReport)
			require.Len(t, controls.ConsistencyReport.Rows, 1)

			row := controls.ConsistencyReport.Rows[0]
			assert.Equal(t, "G1/C1", row.CheckID)
			assert.NotEmpty(t, row.DetectionCondition)
			assert.Equal(t, testCase.expectedStatus, row.Satisfiability)
			assert.Equal(t, testCase.expectedInconsistent, controls.ConsistencyReport.Inconsistent)
			assert.Equal(t, testCase.expectedInconsistent == 0, controls.ConsistencyReport.IsConsistent())
		})
	}
}

func TestRemediationConsistencyReportTable(t *testing.T) {
	controls, err := NewControls(MASTER, []byte(`
---
type: "master"
groups:
- id: G1
  checks:
  - id: G1/C1
    audit: "echo --foo=false"
    tests:
      test_items:
      - flag: "--foo"
        compare:
          op: eq
          value: false
    remediation: "set --foo=false"
`), "")
	require.NoError(t, err)

	table := controls.ConsistencyReport.Table()
	assert.Contains(t, table, "| Check Item | Detection Condition | Remediation Action | Satisfiability |")
	assert.Contains(t, table, "G1/C1")
	assert.Contains(t, table, string(Satisfiable))
}

func TestRemediationConsistencyReportJSON(t *testing.T) {
	controls, err := NewControls(MASTER, []byte(`
---
type: "master"
groups:
- id: G1
  checks:
  - id: G1/C1
    audit: "echo --foo=false"
    tests:
      test_items:
      - flag: "--foo"
        compare:
          op: eq
          value: false
    remediation: "set --foo=false"
`), "")
	require.NoError(t, err)

	out, err := json.Marshal(controls)
	require.NoError(t, err)
	assert.Contains(t, string(out), `"consistency"`)
	assert.Contains(t, string(out), `"check_id":"G1/C1"`)
	assert.Contains(t, string(out), `"satisfiability":"satisfiable"`)
}

func TestRemediationConsistencyPerformance(t *testing.T) {
	var yaml strings.Builder
	yaml.WriteString("---\ntype: \"master\"\ngroups:\n- id: G1\n  checks:\n")
	for i := 0; i < 1000; i++ {
		fmt.Fprintf(&yaml, `
  - id: G1/C%d
    audit: "ps -ef | grep kube-apiserver"
    tests:
      test_items:
      - flag: "--feature-%d"
        compare:
          op: eq
          value: "false"
    remediation: "set --feature-%d=false"
`, i, i, i)
	}

	start := time.Now()
	controls, err := NewControls(MASTER, []byte(yaml.String()), "")
	elapsed := time.Since(start)

	require.NoError(t, err)
	require.NotNil(t, controls.ConsistencyReport)
	assert.Equal(t, 1000, controls.ConsistencyReport.Checked)
	assert.Less(t, elapsed, 300*time.Millisecond, "validating 1000 checks took %s", elapsed)
}
