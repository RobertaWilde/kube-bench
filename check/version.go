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
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// kubeVersionRe matches Kubernetes version strings such as "1.24", "v1.24.3",
// "1.24+" or "1.24.3-gke.100"; only the major and minor numbers are significant.
var kubeVersionRe = regexp.MustCompile(`^v?(\d+)\.(\d+)`)

// parseKubeVersion extracts the major and minor numbers from a Kubernetes
// version string.
func parseKubeVersion(version string) (major, minor int, err error) {
	m := kubeVersionRe.FindStringSubmatch(strings.TrimSpace(version))
	if m == nil {
		return 0, 0, fmt.Errorf("invalid Kubernetes version %q", version)
	}
	major, err = strconv.Atoi(m[1])
	if err != nil {
		return 0, 0, fmt.Errorf("invalid Kubernetes version %q: %v", version, err)
	}
	minor, err = strconv.Atoi(m[2])
	if err != nil {
		return 0, 0, fmt.Errorf("invalid Kubernetes version %q: %v", version, err)
	}
	return major, minor, nil
}

// compareKubeVersions compares two major/minor version pairs, returning a
// negative number, zero or a positive number when a is respectively older
// than, equal to or newer than b.
func compareKubeVersions(aMajor, aMinor, bMajor, bMinor int) int {
	if aMajor != bMajor {
		return aMajor - bMajor
	}
	return aMinor - bMinor
}

// HasVersionConstraints reports whether the check declares Kubernetes version
// constraints (min_version, max_version or versions).
func (c *Check) HasVersionConstraints() bool {
	return c.MinVersion != "" || c.MaxVersion != "" || len(c.Versions) > 0
}

// validateVersionConstraints ensures the version constraints declared by the
// check are well formed. Invalid constraints are a configuration error and
// must be reported rather than silently ignored.
func (c *Check) validateVersionConstraints() error {
	var minMajor, minMinor, maxMajor, maxMinor int
	var err error

	if c.MinVersion != "" {
		minMajor, minMinor, err = parseKubeVersion(c.MinVersion)
		if err != nil {
			return fmt.Errorf("check %s: invalid 'min_version': %v", c.ID, err)
		}
	}
	if c.MaxVersion != "" {
		maxMajor, maxMinor, err = parseKubeVersion(c.MaxVersion)
		if err != nil {
			return fmt.Errorf("check %s: invalid 'max_version': %v", c.ID, err)
		}
	}
	if c.MinVersion != "" && c.MaxVersion != "" &&
		compareKubeVersions(minMajor, minMinor, maxMajor, maxMinor) > 0 {
		return fmt.Errorf("check %s: 'min_version' %q is greater than 'max_version' %q", c.ID, c.MinVersion, c.MaxVersion)
	}
	for _, v := range c.Versions {
		if _, _, err := parseKubeVersion(v); err != nil {
			return fmt.Errorf("check %s: invalid 'versions' entry: %v", c.ID, err)
		}
	}
	return nil
}

// VersionApplies reports whether the check is applicable to a cluster running
// the given Kubernetes version (for example "1.24"). Checks without version
// constraints apply to every cluster. It returns an error when the declared
// constraints or the cluster version cannot be parsed; callers must treat
// such misuse as an error instead of falling back to another version.
func (c *Check) VersionApplies(kubeVersion string) (bool, error) {
	if !c.HasVersionConstraints() {
		return true, nil
	}

	if err := c.validateVersionConstraints(); err != nil {
		return false, err
	}

	major, minor, err := parseKubeVersion(kubeVersion)
	if err != nil {
		return false, fmt.Errorf("check %s declares version constraints but the cluster version is unknown: %v", c.ID, err)
	}

	if len(c.Versions) > 0 {
		listed := false
		for _, v := range c.Versions {
			vMajor, vMinor, err := parseKubeVersion(v)
			if err != nil {
				return false, fmt.Errorf("check %s: invalid 'versions' entry: %v", c.ID, err)
			}
			if compareKubeVersions(major, minor, vMajor, vMinor) == 0 {
				listed = true
				break
			}
		}
		if !listed {
			return false, nil
		}
	}

	if c.MinVersion != "" {
		minMajor, minMinor, _ := parseKubeVersion(c.MinVersion)
		if compareKubeVersions(major, minor, minMajor, minMinor) < 0 {
			return false, nil
		}
	}

	if c.MaxVersion != "" {
		maxMajor, maxMinor, _ := parseKubeVersion(c.MaxVersion)
		if compareKubeVersions(major, minor, maxMajor, maxMinor) > 0 {
			return false, nil
		}
	}

	return true, nil
}
