package check

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Satisfiability is the result of checking whether a remediation action can
// make a check's detection condition pass.
type Satisfiability string

const (
	// Satisfiable means applying the remediation action satisfies the audit
	// condition.
	Satisfiable Satisfiability = "satisfiable"
	// Unsatisfiable means a remediation action exists but the detection
	// condition would still fail after it is applied.
	Unsatisfiable Satisfiability = "unsatisfiable"
	// ExternalDependency means the detection condition depends on a service
	// that cannot be evaluated statically.
	ExternalDependency Satisfiability = "external"
	// MissingRemediation means no remediation action was provided.
	MissingRemediation Satisfiability = "missing"
	// Unverifiable means the check has no machine-readable detection
	// condition, so consistency cannot be proven statically.
	Unverifiable Satisfiability = "unverifiable"
)

// ConsistencyRow is one row of the check item, detection condition,
// remediation action and satisfiability table.
type ConsistencyRow struct {
	CheckID            string         `json:"check_id" yaml:"check_id"`
	DetectionCondition string         `json:"detection_condition" yaml:"detection_condition"`
	RemediationAction  string         `json:"remediation_action" yaml:"remediation_action"`
	Satisfiable        bool           `json:"satisfiable" yaml:"satisfiable"`
	Satisfiability     Satisfiability `json:"satisfiability" yaml:"satisfiability"`
	Reason             string         `json:"reason,omitempty" yaml:"reason,omitempty"`
}

// ConsistencyReport contains the remediation consistency table plus a list of
// rows that fail validation.
type ConsistencyReport struct {
	Checked         int              `json:"checked"`
	Consistent      int              `json:"consistent"`
	Inconsistent    int              `json:"inconsistent"`
	External        int              `json:"external"`
	Missing         int              `json:"missing"`
	Unverifiable    int              `json:"unverifiable"`
	Rows            []ConsistencyRow `json:"rows"`
	Inconsistencies []ConsistencyRow `json:"inconsistencies"`
}

// IsConsistent reports whether every statically verifiable check has a
// remediation action that satisfies its detection condition.
func (r *ConsistencyReport) IsConsistent() bool {
	return r == nil || r.Inconsistent == 0
}

// Table renders the consistency report as a Markdown table.
func (r *ConsistencyReport) Table() string {
	var b strings.Builder
	b.WriteString("| Check Item | Detection Condition | Remediation Action | Satisfiability |\n")
	b.WriteString("|---|---|---|---|\n")
	if r == nil {
		return b.String()
	}
	for _, row := range r.Rows {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n",
			markdownCell(row.CheckID),
			markdownCell(row.DetectionCondition),
			markdownCell(row.RemediationAction),
			markdownCell(string(row.Satisfiability)),
		)
	}
	return b.String()
}

// RemediationConsistency validates every check in controls and returns the
// check item, detection condition, remediation action and satisfiability table.
func (controls *Controls) RemediationConsistency() *ConsistencyReport {
	return ValidateRemediationConsistency(controls)
}

// ValidateRemediationConsistency validates every check in controls. It is the
// method form of the package-level validation function.
func (controls *Controls) ValidateRemediationConsistency() *ConsistencyReport {
	return ValidateRemediationConsistency(controls)
}

// ValidateRemediationConsistency validates every check in controls.
func ValidateRemediationConsistency(controls *Controls) *ConsistencyReport {
	report := &ConsistencyReport{
		Rows:            []ConsistencyRow{},
		Inconsistencies: []ConsistencyRow{},
	}
	if controls == nil {
		return report
	}

	for _, group := range controls.Groups {
		for _, checkItem := range group.Checks {
			if checkItem == nil {
				continue
			}
			row := checkItem.consistencyRow()
			report.Checked++
			report.Rows = append(report.Rows, row)
			switch row.Satisfiability {
			case Satisfiable:
				report.Consistent++
			case ExternalDependency:
				report.External++
			case MissingRemediation:
				report.Missing++
				report.Inconsistent++
				report.Inconsistencies = append(report.Inconsistencies, row)
			case Unsatisfiable:
				report.Inconsistent++
				report.Inconsistencies = append(report.Inconsistencies, row)
			case Unverifiable:
				report.Unverifiable++
			}
		}
	}
	return report
}

// CheckRemediationConsistency validates a single check.
func CheckRemediationConsistency(c *Check) ConsistencyRow {
	return c.ValidateRemediationConsistency()
}

// ValidateRemediationConsistency checks a single check and returns its table
// row.
func (c *Check) ValidateRemediationConsistency() ConsistencyRow {
	if c == nil {
		return ConsistencyRow{}
	}
	return c.consistencyRow()
}

type consistencyCondition struct {
	kind       string
	key        string
	keys       []string
	set        bool
	compareOp  string
	compareVal string
	display    string
}

func (c *Check) consistencyRow() ConsistencyRow {
	row := ConsistencyRow{CheckID: c.ID}
	conditions := detectionConditions(c.Tests)
	row.DetectionCondition = formatDetectionCondition(c.Tests, conditions)

	text := c.remediationText()
	actions := parseRemediationActions(text)
	row.RemediationAction = summarizeRemediationActions(text, actions)

	if strings.TrimSpace(text) == "" {
		row.Satisfiability = MissingRemediation
		row.Reason = "remediation action is missing"
		return row
	}

	if checkDependsOnExternalService(c) {
		row.Satisfiability = ExternalDependency
		row.Reason = "detection condition depends on an external service"
		return row
	}

	if len(conditions) == 0 {
		row.Satisfiability = Unverifiable
		row.Reason = "check has no machine-readable detection condition"
		return row
	}

	binOp := and
	if c.Tests != nil && c.Tests.BinOp != "" {
		binOp = c.Tests.BinOp
	}

	allSatisfied := true
	anySatisfied := false
	var reasons []string
	for i := range conditions {
		cond := &conditions[i]
		satisfied, relevant, reason := actions.satisfies(cond)
		if satisfied {
			anySatisfied = true
			continue
		}
		allSatisfied = false
		if !relevant {
			reason = fmt.Sprintf("remediation does not address %s", cond.display)
		}
		reasons = append(reasons, reason)
	}

	pass := allSatisfied
	if binOp == or {
		pass = anySatisfied
	}
	if pass {
		row.Satisfiable = true
		row.Satisfiability = Satisfiable
		return row
	}

	row.Satisfiability = Unsatisfiable
	row.Reason = strings.Join(deduplicateStrings(reasons), "; ")
	return row
}

func (c *Check) remediationText() string {
	parts := []string{}
	if strings.TrimSpace(c.Remediation) != "" {
		parts = append(parts, c.Remediation)
	}
	for _, remediation := range c.Remediations {
		if strings.TrimSpace(remediation) != "" {
			parts = append(parts, remediation)
		}
	}
	return strings.Join(parts, "\n")
}

func detectionConditions(ts *tests) []consistencyCondition {
	if ts == nil {
		return nil
	}
	conditions := make([]consistencyCondition, 0, len(ts.TestItems))
	for _, test := range ts.TestItems {
		if test == nil {
			continue
		}
		keys := conditionLookupKeys(test)
		if len(keys) == 0 {
			continue
		}
		kind := "flag"
		key := keys[0]
		switch {
		case test.Path != "":
			kind = "path"
			key = test.Path
		case test.Env != "":
			kind = "env"
			key = test.Env
		case test.Flag != "":
			key = test.Flag
		}
		conditions = append(conditions, consistencyCondition{
			kind:       kind,
			key:        key,
			keys:       keys,
			set:        test.Set,
			compareOp:  test.Compare.Op,
			compareVal: test.Compare.Value,
			display:    formatTestItemCondition(test),
		})
	}
	return conditions
}

func formatDetectionCondition(ts *tests, conditions []consistencyCondition) string {
	if len(conditions) == 0 {
		return ""
	}
	parts := make([]string, 0, len(conditions))
	for i := range conditions {
		parts = append(parts, conditions[i].display)
	}
	op := "AND"
	if ts != nil && ts.BinOp == or {
		op = "OR"
	}
	return strings.Join(parts, " "+op+" ")
}

func formatTestItemCondition(test *testItem) string {
	kind := "flag"
	key := test.Flag
	switch {
	case test.Path != "":
		kind = "path"
		key = test.Path
	case test.Env != "":
		kind = "env"
		key = test.Env
	}
	presence := "present"
	if !test.Set {
		presence = "absent"
	}
	condition := fmt.Sprintf("%s %s %s", kind, key, presence)
	if test.Compare.Op != "" {
		condition = fmt.Sprintf("%s %s %q", condition, test.Compare.Op, test.Compare.Value)
	}
	return condition
}

type actionKind uint8

const (
	actionFlag actionKind = iota
	actionField
	actionPermission
	actionOwnership
)

type parsedAction struct {
	kind   actionKind
	key    string
	value  string
	remove bool
	raw    string
}

type actionIndex struct {
	actions []parsedAction
	byKey   map[string][]int
	text    string
}

func newActionIndex() *actionIndex {
	return &actionIndex{byKey: make(map[string][]int)}
}

func (idx *actionIndex) add(action parsedAction) {
	action.key = normalizeActionKey(action.key)
	if action.key == "" {
		return
	}
	for i := range idx.actions {
		existing := &idx.actions[i]
		if existing.kind == action.kind &&
			existing.key == action.key &&
			existing.value == action.value &&
			existing.remove == action.remove {
			return
		}
	}
	idx.actions = append(idx.actions, action)
	index := len(idx.actions) - 1
	idx.byKey[action.key] = append(idx.byKey[action.key], index)
	if action.kind == actionPermission {
		idx.byKey["permissions"] = appendUniqueIndex(idx.byKey["permissions"], index)
	}
	if action.kind == actionOwnership {
		idx.byKey["ownership"] = appendUniqueIndex(idx.byKey["ownership"], index)
		idx.byKey[normalizeActionKey(action.value)] = appendUniqueIndex(idx.byKey[normalizeActionKey(action.value)], index)
	}
}

func appendUniqueIndex(indices []int, index int) []int {
	for _, existing := range indices {
		if existing == index {
			return indices
		}
	}
	return append(indices, index)
}

func (idx *actionIndex) lookup(keys []string) []int {
	seen := make(map[int]bool)
	var result []int
	for _, key := range keys {
		key = normalizeActionKey(key)
		for _, index := range idx.byKey[key] {
			if seen[index] {
				continue
			}
			seen[index] = true
			result = append(result, index)
		}
	}
	sort.Ints(result)
	return result
}

func (idx *actionIndex) satisfies(cond *consistencyCondition) (bool, bool, string) {
	indices := idx.lookup(cond.keys)
	if len(indices) == 0 {
		if idx.fallbackSatisfies(cond) {
			return true, true, ""
		}
		return false, false, ""
	}

	for _, index := range indices {
		action := &idx.actions[index]
		if actionSatisfiesCondition(cond, action) {
			return true, true, ""
		}
	}

	action := &idx.actions[indices[0]]
	return false, true, formatUnsatisfiedReason(cond, action)
}

func (idx *actionIndex) fallbackSatisfies(cond *consistencyCondition) bool {
	text := strings.ToLower(idx.text)
	if text == "" {
		return false
	}
	value := strings.ToLower(cond.compareVal)

	if !cond.set {
		if !removalActionRegexp.MatchString(text) {
			return false
		}
		for _, key := range cond.keys {
			if strings.Contains(text, strings.ToLower(key)) {
				return true
			}
		}
		return false
	}

	switch cond.compareOp {
	case "nothave":
		return removalActionRegexp.MatchString(text) && strings.Contains(text, value)
	case "has":
		return strings.Contains(text, value)
	case "valid_elements":
		elements := splitAndRemoveLastSeparator(cond.compareVal, defaultArraySeparator)
		for _, element := range elements {
			if strings.Contains(text, strings.ToLower(element)) {
				return true
			}
		}
	}
	return false
}

func actionSatisfiesCondition(cond *consistencyCondition, action *parsedAction) bool {
	if !cond.set {
		return action.remove
	}
	if action.remove {
		return false
	}
	if cond.compareOp == "" {
		return true
	}

	value := action.value
	if value == "" && action.kind == actionFlag {
		value = "true"
	}
	if value == "" {
		return false
	}
	if cond.compareOp == "regex" {
		if _, err := regexp.Compile(cond.compareVal); err != nil {
			return false
		}
	}

	_, result := compareOp(cond.compareOp, value, cond.compareVal, cond.key)
	return result
}

func formatUnsatisfiedReason(cond *consistencyCondition, action *parsedAction) string {
	if !cond.set {
		return fmt.Sprintf("remediation action %q does not remove %s", action.raw, cond.display)
	}
	if action.remove {
		return fmt.Sprintf("remediation removes %s but the check requires it to be present", action.key)
	}
	return fmt.Sprintf("remediation action %q does not satisfy %s", action.raw, cond.display)
}

func conditionLookupKeys(test *testItem) []string {
	var keys []string
	if test.Path != "" {
		path := normalizePathKey(test.Path)
		keys = append(keys, path)
		if leaf := leafPathKey(path); leaf != "" && leaf != path {
			keys = append(keys, leaf)
		}
	}
	if test.Env != "" {
		keys = append(keys, test.Env)
	}
	if test.Flag != "" {
		flag := strings.TrimSpace(test.Flag)
		if strings.Contains(flag, "=") {
			parts := strings.SplitN(flag, "=", 2)
			keys = append(keys, parts[0])
			flag = parts[0]
		}
		keys = append(keys, strings.TrimLeft(flag, "-"))
	}
	return deduplicateStrings(keys)
}

func normalizeActionKey(key string) string {
	key = strings.TrimSpace(key)
	key = strings.Trim(key, "`\"'")
	key = strings.TrimLeft(key, "-.")
	key = strings.ReplaceAll(key, ":", ".")
	key = strings.ReplaceAll(key, " ", ".")
	key = strings.ReplaceAll(key, "/", ".")
	for strings.Contains(key, "..") {
		key = strings.ReplaceAll(key, "..", ".")
	}
	key = strings.Trim(key, ".")
	return strings.ToLower(key)
}

func normalizePathKey(path string) string {
	path = strings.TrimSpace(path)
	path = strings.Trim(path, "{}")
	path = strings.TrimPrefix(path, "$")
	path = strings.TrimLeft(path, ".")
	path = regexpBracketIndex.ReplaceAllString(path, ".$1")
	return normalizeActionKey(path)
}

func leafPathKey(path string) string {
	if idx := strings.LastIndex(path, "."); idx >= 0 {
		return path[idx+1:]
	}
	return path
}

var (
	regexpBracketIndex     = regexp.MustCompile(`\[([^\]]+)\]`)
	flagActionRegexp       = regexp.MustCompile("--([A-Za-z0-9][A-Za-z0-9_.-]*)(?:[=:]([^\\s`'\"#;]+))?")
	configActionRegexp     = regexp.MustCompile("(?m)([A-Za-z_][A-Za-z0-9_.-]*(?:[.:][A-Za-z0-9_.-]+)*)[ \\t]*(?::|=)[ \\t]*([^\\s`'\"#;]+)")
	quotedKeyActionRegexp  = regexp.MustCompile("(?i)`([^`\\n]+)`[^`\\n]{0,120}?(?:to|as|=|:)[ \\t]*`?([^\\s`'\",;]+)`?")
	plainSetActionRegexp   = regexp.MustCompile(`(?i)\b(?:set|change|edit|configure)[ \t]+([A-Za-z0-9_.:-]+)[ \t]+(?:to|as)[ \t]+([^ \t,.;]+)`)
	chmodActionRegexp      = regexp.MustCompile(`(?m)\bchmod\b(?:[ \t]+-[A-Za-z]+)*[ \t]+([^ \t\n]+)[ \t]+([^ \t\n]+)`)
	chownActionRegexp      = regexp.MustCompile(`(?m)\bchown\b(?:[ \t]+-[A-Za-z]+)*[ \t]+([^ \t\n]+)[ \t]+([^ \t\n]+)`)
	removalActionRegexp    = regexp.MustCompile(`(?:remove|unset|delete|omit|comment out|do not set|should not be set|must not be set|not present|without)`)
	externalDependencyRe   = regexp.MustCompile(`(?:^|[ \t\n])(?:curl|wget|kubectl|aws|az|gcloud|ssh|scp|nc|telnet|dig|nslookup|openssl)(?:[ \t\n]|$)|https?://`)
	proseNoiseFieldPattern = regexp.MustCompile(`^(?:ref|reference|note|option|step|example|for)$`)
)

func parseRemediationActions(text string) *actionIndex {
	idx := newActionIndex()
	idx.text = text
	if strings.TrimSpace(text) == "" {
		return idx
	}

	lines := strings.Split(text, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lowerLine := strings.ToLower(line)
		removalLine := removalActionRegexp.MatchString(lowerLine)

		for _, match := range flagActionRegexp.FindAllStringSubmatch(line, -1) {
			name := match[1]
			value := cleanActionValue(match[2])
			if removalLine {
				idx.add(parsedAction{kind: actionFlag, key: name, remove: true, raw: match[0]})
				continue
			}
			idx.add(parsedAction{kind: actionFlag, key: name, value: value, raw: match[0]})
			addNestedActions(idx, value)
		}

		for _, match := range configActionRegexp.FindAllStringSubmatch(line, -1) {
			key := strings.TrimSpace(match[1])
			if proseNoiseFieldPattern.MatchString(strings.ToLower(key)) {
				continue
			}
			value := cleanActionValue(match[2])
			if removalLine {
				idx.add(parsedAction{kind: actionField, key: key, remove: true, raw: match[0]})
				continue
			}
			idx.add(parsedAction{kind: actionField, key: key, value: value, raw: match[0]})
			addNestedActions(idx, value)
		}

		for _, match := range quotedKeyActionRegexp.FindAllStringSubmatch(line, -1) {
			idx.add(parsedAction{
				kind:  actionField,
				key:   match[1],
				value: cleanActionValue(match[2]),
				raw:   match[0],
			})
		}

		for _, match := range plainSetActionRegexp.FindAllStringSubmatch(line, -1) {
			idx.add(parsedAction{
				kind:  actionField,
				key:   match[1],
				value: cleanActionValue(match[2]),
				raw:   match[0],
			})
		}

		for _, match := range chmodActionRegexp.FindAllStringSubmatch(line, -1) {
			idx.add(parsedAction{
				kind:  actionPermission,
				key:   "permissions",
				value: cleanActionValue(match[1]),
				raw:   match[0],
			})
		}

		for _, match := range chownActionRegexp.FindAllStringSubmatch(line, -1) {
			owner := cleanActionValue(match[1])
			idx.add(parsedAction{
				kind:  actionOwnership,
				key:   "ownership",
				value: owner,
				raw:   match[0],
			})
		}
	}

	return idx
}

func addNestedActions(idx *actionIndex, value string) {
	if !strings.Contains(value, "=") {
		return
	}
	for _, item := range strings.Split(value, ",") {
		parts := strings.SplitN(item, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		if key == "" || key == "..." {
			continue
		}
		idx.add(parsedAction{
			kind:  actionField,
			key:   key,
			value: cleanActionValue(parts[1]),
			raw:   item,
		})
	}
}

func cleanActionValue(value string) string {
	value = strings.TrimSpace(value)
	value = strings.Trim(value, "`\"'")
	value = strings.TrimRight(value, ",;)]}")
	value = strings.TrimSuffix(value, "`")
	if value == "" {
		return ""
	}
	if value[0] == '`' || value[0] == '\'' || value[0] == '"' {
		value = strings.Trim(value, "`\"'")
	}
	lower := strings.ToLower(value)
	if strings.HasSuffix(lower, ".") && (lower == "true." || lower == "false." || isNumericString(strings.TrimSuffix(lower, "."))) {
		value = strings.TrimSuffix(value, ".")
	}
	return value
}

func isNumericString(value string) bool {
	if value == "" {
		return false
	}
	_, err := strconv.Atoi(value)
	return err == nil
}

func summarizeRemediationActions(text string, actions *actionIndex) string {
	if len(actions.actions) == 0 {
		return strings.TrimSpace(text)
	}
	seen := make(map[string]bool)
	var parts []string
	for _, action := range actions.actions {
		raw := strings.TrimSpace(action.raw)
		if raw == "" || seen[raw] {
			continue
		}
		seen[raw] = true
		parts = append(parts, raw)
	}
	return strings.Join(parts, "; ")
}

func checkDependsOnExternalService(c *Check) bool {
	command := strings.ToLower(strings.Join([]string{c.Audit, c.AuditConfig, c.AuditEnv}, " "))
	if externalDependencyRe.MatchString(command) {
		return true
	}
	text := strings.ToLower(c.Text)
	return strings.Contains(text, "external service") ||
		strings.Contains(text, "external endpoint") ||
		strings.Contains(text, "external api") ||
		strings.Contains(text, "third-party service")
}

func deduplicateStrings(values []string) []string {
	seen := make(map[string]bool)
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	return result
}

func markdownCell(value string) string {
	value = strings.ReplaceAll(value, "|", "\\|")
	value = strings.ReplaceAll(value, "\r", " ")
	value = strings.ReplaceAll(value, "\n", "<br>")
	if value == "" {
		value = "-"
	}
	return value
}
