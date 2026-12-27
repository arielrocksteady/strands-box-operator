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

// Package records reads the control-plane records that Box Core writes to its telemetry file.
package records

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"time"
)

const (
	controlScope = "strands-box.control"
	keyPrefix    = "strands.box.control."
	maxLineBytes = 64 << 20
)

// Run is what the control-plane records say about the last run in a records file.
type Run struct {
	// Started is the time of the last box_started record. It is zero when the file holds none.
	Started time.Time
	// PolicyInstalled is true when the run recorded a policy_installed with outcome ok.
	PolicyInstalled bool
	// PolicyRefusal is the reason Box gave when it refused a policy after the last install. The
	// earlier policy stays loaded.
	PolicyRefusal string
	// RefusedDigest is the digest of that refused policy, when the record names one.
	RefusedDigest string
	// Digest is the digest of the last policy that Box installed. Releases up to v0.4.1 record none.
	Digest string
	// Enforcement is "enforce" or "log_only", from the last policy_installed record.
	Enforcement string
	// WorkloadStarted is true when the workload runs inside its containment.
	WorkloadStarted bool
	// Stopped is true when the run recorded box_stopped.
	Stopped bool
}

type line struct {
	ResourceLogs []struct {
		ScopeLogs []struct {
			Scope struct {
				Name string `json:"name"`
			} `json:"scope"`
			LogRecords []struct {
				TimeUnixNano string `json:"timeUnixNano"`
				Attributes   []struct {
					Key   string `json:"key"`
					Value struct {
						StringValue string `json:"stringValue"`
					} `json:"value"`
				} `json:"attributes"`
			} `json:"logRecords"`
		} `json:"scopeLogs"`
	} `json:"resourceLogs"`
}

// LastRun reads a records file and returns the state of its last run.
// A line that is not complete JSON is skipped, because Box Core can be mid-append.
func LastRun(r io.Reader) (Run, error) {
	var run Run
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 1<<20), maxLineBytes)
	needle := []byte(controlScope)
	for scanner.Scan() {
		raw := scanner.Bytes()
		if !bytes.Contains(raw, needle) {
			continue
		}
		var l line
		if err := json.Unmarshal(raw, &l); err != nil {
			continue
		}
		for _, rl := range l.ResourceLogs {
			for _, sl := range rl.ScopeLogs {
				if sl.Scope.Name != controlScope {
					continue
				}
				for _, rec := range sl.LogRecords {
					attrs := map[string]string{}
					for _, a := range rec.Attributes {
						attrs[a.Key] = a.Value.StringValue
					}
					apply(&run, attrs, rec.TimeUnixNano)
				}
			}
		}
	}
	return run, scanner.Err()
}

func apply(run *Run, attrs map[string]string, timeUnixNano string) {
	ok := attrs[keyPrefix+"outcome"] == "ok"
	switch attrs[keyPrefix+"operation"] {
	case "box_started":
		*run = Run{}
		if nanos, err := strconv.ParseInt(timeUnixNano, 10, 64); err == nil {
			run.Started = time.Unix(0, nanos)
		}
	case "policy_installed":
		if !ok {
			run.PolicyRefusal = attrs[keyPrefix+"reason"]
			run.RefusedDigest = attrs[keyPrefix+"digest"]
			return
		}
		run.PolicyInstalled = true
		run.Digest = attrs[keyPrefix+"digest"]
		run.Enforcement = attrs[keyPrefix+"enforcement"]
		run.PolicyRefusal, run.RefusedDigest = "", ""
	case "policy_refused":
		run.PolicyRefusal = attrs[keyPrefix+"reason"]
		run.RefusedDigest = attrs[keyPrefix+"digest"]
	case "workload_started":
		run.WorkloadStarted = ok
	case "box_stopped":
		run.Stopped = true
	}
}
