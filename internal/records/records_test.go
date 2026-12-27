/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package records

import (
	"fmt"
	"strings"
	"testing"
)

// control returns one records line in the form Box Core v0.4.1 writes.
func control(nanos int64, attributes ...string) string {
	var attrs []string
	for i := 0; i+1 < len(attributes); i += 2 {
		attrs = append(attrs, fmt.Sprintf(`{"key":"strands.box.control.%s","value":{"stringValue":%q}}`, attributes[i], attributes[i+1]))
	}
	return fmt.Sprintf(`{"resourceLogs":[{"scopeLogs":[{"scope":{"name":"strands-box.control"},"logRecords":[{"timeUnixNano":"%d","attributes":[%s]}]}]}]}`,
		nanos, strings.Join(attrs, ","))
}

const decision = `{"resourceLogs":[{"scopeLogs":[{"scope":{"name":"strands-box.policy"},"logRecords":[{"timeUnixNano":"5","attributes":[{"key":"strands.box.policy.verdict","value":{"stringValue":"permit"}}]}]}]}]}`

func TestLastRun(t *testing.T) {
	file := strings.Join([]string{
		control(1, "operation", "box_started", "outcome", "ok"),
		control(2, "operation", "policy_installed", "outcome", "ok", "enforcement", "enforce"),
		control(3, "operation", "workload_started", "outcome", "ok"),
		decision,
		control(4, "operation", "box_stopped", "outcome", "ok"),
		control(10, "operation", "box_started", "outcome", "ok"),
		control(11, "operation", "policy_installed", "outcome", "ok", "enforcement", "log_only", "digest", "sha256:abc"),
		control(12, "operation", "workload_started", "outcome", "ok"),
		`{"resourceLogs":[{"scopeLogs":[{"scope":{"name":"strands-box.control"},"logRec`,
	}, "\n")

	run, err := LastRun(strings.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	if run.Started.UnixNano() != 10 {
		t.Errorf("the run started at %d, want the second box_started", run.Started.UnixNano())
	}
	if !run.PolicyInstalled || !run.WorkloadStarted || run.Stopped {
		t.Errorf("the second run is not reported as running: %+v", run)
	}
	if run.Digest != "sha256:abc" || run.Enforcement != "log_only" {
		t.Errorf("got digest %q and enforcement %q", run.Digest, run.Enforcement)
	}
}

func TestLastRunReportsARefusedPolicy(t *testing.T) {
	file := strings.Join([]string{
		control(1, "operation", "box_started", "outcome", "ok"),
		control(2, "operation", "policy_installed", "outcome", "refused", "reason", "will not load"),
		control(3, "operation", "box_stopped", "outcome", "refused"),
	}, "\n")
	run, err := LastRun(strings.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	if run.PolicyInstalled || run.PolicyRefusal != "will not load" || !run.Stopped {
		t.Errorf("a refused policy is reported as %+v", run)
	}
}

func TestLastRunOfAnEmptyFile(t *testing.T) {
	run, err := LastRun(strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	if !run.Started.IsZero() {
		t.Error("an empty file reports a run")
	}
}
