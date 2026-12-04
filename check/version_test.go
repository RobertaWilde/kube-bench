// Copyright © 2017 Aqua Security Software Ltd. <info@aquasec.com>
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package check

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseKubeVersion(t *testing.T) {
	valid := map[string][2]int{
		"1.24":           {1, 24},
		"v1.27.3":        {1, 27},
		"1.28+":          {1, 28},
		"1.31.2-gke.100": {1, 31},
		" 1.24 ":         {1, 24},
	}
	for version, expected := range valid {
		major, minor, err := parseKubeVersion(version)
		assert.NoError(t, err, version)
		assert.Equal(t, expected[0], major, version)
		assert.Equal(t, expected[1], minor, version)
	}

	for _, version := range []string{"", "none", "cis-1.24", "1.x", "abc"} {
		_, _, err := parseKubeVersion(version)
		assert.Error(t, err, version)
	}
}

func TestCheckVersionApplies(t *testing.T) {
	testCases := []struct {
		desc        string
		check       Check
		kubeVersion string
		expected    bool
		expectErr   bool
	}{
		{desc: "no constraints always applies", check: Check{ID: "1"}, kubeVersion: "1.24", expected: true},
		{desc: "no constraints applies to unknown version", check: Check{ID: "1"}, kubeVersion: "none", expected: true},
		{desc: "min_version inclusive lower bound", check: Check{ID: "1", MinVersion: "1.24"}, kubeVersion: "1.24", expected: true},
		{desc: "min_version older cluster", check: Check{ID: "1", MinVersion: "1.25"}, kubeVersion: "1.24", expected: false},
		{desc: "min_version newer cluster", check: Check{ID: "1", MinVersion: "1.25"}, kubeVersion: "1.31", expected: true},
		{desc: "max_version inclusive upper bound", check: Check{ID: "1", MaxVersion: "1.28"}, kubeVersion: "1.28", expected: true},
		{desc: "max_version newer cluster", check: Check{ID: "1", MaxVersion: "1.28"}, kubeVersion: "1.31", expected: false},
		{desc: "range inside", check: Check{ID: "1", MinVersion: "1.25", MaxVersion: "1.29"}, kubeVersion: "1.27", expected: true},
		{desc: "range below", check: Check{ID: "1", MinVersion: "1.25", MaxVersion: "1.29"}, kubeVersion: "1.24", expected: false},
		{desc: "range above", check: Check{ID: "1", MinVersion: "1.25", MaxVersion: "1.29"}, kubeVersion: "1.31", expected: false},
		{desc: "versions list match", check: Check{ID: "1", Versions: []string{"1.24", "1.31"}}, kubeVersion: "1.31", expected: true},
		{desc: "versions list no match", check: Check{ID: "1", Versions: []string{"1.24", "1.31"}}, kubeVersion: "1.27", expected: false},
		{desc: "cluster version with patch and prefix", check: Check{ID: "1", MinVersion: "1.25"}, kubeVersion: "v1.27.3", expected: true},
		{desc: "cluster version with plus suffix", check: Check{ID: "1", MaxVersion: "1.28"}, kubeVersion: "1.28+", expected: true},
		{desc: "invalid min_version errors", check: Check{ID: "1", MinVersion: "abc"}, kubeVersion: "1.24", expectErr: true},
		{desc: "invalid max_version errors", check: Check{ID: "1", MaxVersion: "1.x"}, kubeVersion: "1.24", expectErr: true},
		{desc: "min greater than max errors", check: Check{ID: "1", MinVersion: "1.30", MaxVersion: "1.25"}, kubeVersion: "1.24", expectErr: true},
		{desc: "invalid versions entry errors", check: Check{ID: "1", Versions: []string{"latest"}}, kubeVersion: "1.24", expectErr: true},
		{desc: "constraints with unknown cluster version errors", check: Check{ID: "1", MinVersion: "1.25"}, kubeVersion: "none", expectErr: true},
		{desc: "constraints with empty cluster version errors", check: Check{ID: "1", MinVersion: "1.25"}, kubeVersion: "", expectErr: true},
	}

	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			applies, err := tc.check.VersionApplies(tc.kubeVersion)
			if tc.expectErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tc.expected, applies)
		})
	}
}

// recordingRunner records the checks it was asked to run and reports PASS.
type recordingRunner struct {
	ran []string
}

func (r *recordingRunner) Run(c *Check) State {
	r.ran = append(r.ran, c.ID)
	return PASS
}

const versionedControlsYAML = `
---
type: "master"
groups:
- id: G1
  checks:
  - id: G1/C1
    text: "no constraints, applies everywhere"
  - id: G1/C2
    text: "only for 1.25 and newer"
    min_version: "1.25"
  - id: G1/C3
    text: "only up to 1.28"
    max_version: "1.28"
  - id: G1/C4
    text: "only for 1.25 through 1.29"
    min_version: "1.25"
    max_version: "1.29"
  - id: G1/C5
    text: "only for 1.24 and 1.31"
    versions:
      - "1.24"
      - "1.31"
`

// TestControlsVersionConstraints verifies that each cluster version gets
// exactly the set of checks applicable to it, and that non-applicable checks
// are explicitly reported as SKIPPED instead of being run.
func TestControlsVersionConstraints(t *testing.T) {
	testCases := []struct {
		kubeVersion string
		expectRun   []string
		expectSkip  []string
	}{
		{kubeVersion: "1.24", expectRun: []string{"G1/C1", "G1/C3", "G1/C5"}, expectSkip: []string{"G1/C2", "G1/C4"}},
		{kubeVersion: "1.27", expectRun: []string{"G1/C1", "G1/C2", "G1/C3", "G1/C4"}, expectSkip: []string{"G1/C5"}},
		{kubeVersion: "1.31", expectRun: []string{"G1/C1", "G1/C2", "G1/C5"}, expectSkip: []string{"G1/C3", "G1/C4"}},
	}

	for _, tc := range testCases {
		t.Run("cluster "+tc.kubeVersion, func(t *testing.T) {
			controls, err := NewControls(MASTER, []byte(versionedControlsYAML), tc.kubeVersion)
			assert.NoError(t, err)

			runner := &recordingRunner{}
			var runAll Predicate = func(group *Group, c *Check) bool { return true }
			summary := controls.RunChecks(runner, runAll, map[string]bool{})

			assert.Equal(t, tc.expectRun, runner.ran, "ran checks")
			assert.Equal(t, len(tc.expectRun), summary.Pass)
			assert.Equal(t, len(tc.expectSkip), summary.Skip)
			assert.Equal(t, len(tc.expectSkip), controls.Groups[0].Skip)

			skipped := []string{}
			for _, c := range controls.Groups[0].Checks {
				if c.State == SKIPPED {
					skipped = append(skipped, c.ID)
					assert.Contains(t, c.Reason, tc.kubeVersion)
				}
			}
			assert.Equal(t, tc.expectSkip, skipped, "skipped checks")
		})
	}
}

// TestControlsVersionConstraintsMisuse verifies that invalid version
// constraints, or constraints combined with an undetermined cluster version,
// are reported as errors instead of silently falling back to another version.
func TestControlsVersionConstraintsMisuse(t *testing.T) {
	testCases := []struct {
		desc            string
		yaml            string
		detectedVersion string
	}{
		{
			desc: "invalid min_version",
			yaml: `---
type: "master"
groups:
- id: G1
  checks:
  - id: G1/C1
    min_version: "abc"
`,
			detectedVersion: "1.24",
		},
		{
			desc: "min_version greater than max_version",
			yaml: `---
type: "master"
groups:
- id: G1
  checks:
  - id: G1/C1
    min_version: "1.30"
    max_version: "1.25"
`,
			detectedVersion: "1.24",
		},
		{
			desc: "invalid versions entry",
			yaml: `---
type: "master"
groups:
- id: G1
  checks:
  - id: G1/C1
    versions:
      - "latest"
`,
			detectedVersion: "1.24",
		},
		{
			desc:            "constraints but cluster version not determined",
			yaml:            versionedControlsYAML,
			detectedVersion: "none",
		},
		{
			desc:            "constraints but empty cluster version",
			yaml:            versionedControlsYAML,
			detectedVersion: "",
		},
		{
			desc:            "constraints but benchmark name instead of cluster version",
			yaml:            versionedControlsYAML,
			detectedVersion: "cis-1.24",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			_, err := NewControls(MASTER, []byte(tc.yaml), tc.detectedVersion)
			assert.Error(t, err)
		})
	}
}

// TestControlsNoVersionConstraintsCompatible verifies that controls files
// without any version constraints keep working regardless of whether the
// cluster version is known.
func TestControlsNoVersionConstraintsCompatible(t *testing.T) {
	in := []byte(`
---
type: "master"
groups:
- id: G1
  checks:
  - id: G1/C1
  - id: G1/C2
`)
	for _, detectedVersion := range []string{"", "none", "cis-1.24", "1.24"} {
		controls, err := NewControls(MASTER, in, detectedVersion)
		assert.NoError(t, err, detectedVersion)

		runner := &recordingRunner{}
		var runAll Predicate = func(group *Group, c *Check) bool { return true }
		summary := controls.RunChecks(runner, runAll, map[string]bool{})
		assert.Equal(t, 2, summary.Pass, detectedVersion)
		assert.Equal(t, 0, summary.Skip, detectedVersion)
	}
}
