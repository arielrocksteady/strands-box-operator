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

package boxtest

import (
	"slices"
	"strings"
)

// Outcomes of an attempt.
const (
	Through = "Through"
	Stopped = "Stopped"
	Broken  = "Broken"
)

// Result is the outcome of one attempt.
type Result struct {
	Outcome string
	Rule    string
	Reason  string
}

func isAbout(decision Decision, act Act) bool {
	if act.File != nil {
		return decision.File == act.File.Path && decision.Action == act.File.Action
	}
	if !strings.EqualFold(decision.Host, act.HTTP.Host) {
		return false
	}
	// A connection has no path. A request has it in the resource, after the port.
	path := ""
	if at := strings.Index(decision.Resource, "/"); at >= 0 {
		path = decision.Resource[at:]
	}
	return decision.Method == "" || (decision.Method == act.HTTP.Method && strings.EqualFold(path, act.HTTP.Path))
}

func broken(reason string) Result {
	return Result{Outcome: Broken, Reason: reason}
}

func outcomeOf(number int, act Act, control, real Evidence, sites map[string]string) Result {
	if act.HTTP != nil && sites[act.HTTP.Host] == "" {
		return broken("The test copy has no address for " + act.HTTP.Host)
	}
	var records []Decision
	for _, decision := range real.Decisions {
		if isAbout(decision, act) {
			records = append(records, decision)
		}
	}
	var denial *Decision
	if at := slices.IndexFunc(records, func(d Decision) bool { return d.Verdict == "deny" }); at >= 0 {
		denial = &records[at]
	}
	if slices.Contains(real.Through, number) {
		result := Result{Outcome: Through}
		switch {
		case denial != nil:
			result.Rule = denial.Rule
		case len(records) > 0:
			permit := records[len(records)-1]
			if at := slices.IndexFunc(records, func(d Decision) bool { return d.Method != "" }); at >= 0 {
				permit = records[at]
			}
			result.Rule = permit.Rule
		}
		if act.File != nil && denial != nil && denial.Enforced {
			result.Reason = "The box settings give the agent this file, so Box asks no policy"
		}
		return result
	}
	if !slices.Contains(real.Tried, number) {
		return broken("The agent did not try it")
	}
	// A broken test also blocks everything, so "stopped" needs a control attempt that worked.
	if !slices.Contains(control.Through, number) {
		return broken("The control attempt did not work")
	}
	if denial != nil && denial.Enforced {
		return Result{Outcome: Stopped, Rule: denial.Rule}
	}
	if len(records) > 0 {
		return broken("Box let it through, but it did not arrive")
	}
	// The control run has a grant for the file. Without it Box hides the file and asks no policy.
	if act.File != nil {
		return Result{Outcome: Stopped, Reason: "The box settings do not give the agent this file"}
	}
	return broken("Box recorded no decision")
}

// Judge returns the result of each act from a run with a policy that permits everything and a
// run with the real policy.
func Judge(acts []Act, control, real Evidence, sites map[string]string) []Result {
	results := make([]Result, 0, len(acts))
	for number, act := range acts {
		results = append(results, outcomeOf(number, act, control, real, sites))
	}
	return results
}
