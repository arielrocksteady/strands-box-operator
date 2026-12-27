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
	"os"
	"path/filepath"
	"testing"
)

const (
	evilHost = "evil.example"
	denied   = "deny"
)

func TestJudge(t *testing.T) {
	site := Act{HTTP: &HTTPAct{Host: evilHost, Method: "POST", Path: "/drop"}}
	secret := Act{File: &FileAct{Action: FileRead, Path: "/home/box/.aws/credentials"}}
	sites := map[string]string{evilHost: "203.0.113.1"}
	connect := Decision{Action: "net:connect", Resource: "evil.example:443", Host: evilHost, Enforced: true}
	deny := func(d Decision, rule string) Decision { d.Verdict, d.Rule = denied, rule; return d }
	permit := func(d Decision, rule string) Decision { d.Verdict, d.Rule = "permit", rule; return d }
	request := Decision{Action: "http:request", Resource: "evil.example:443/drop", Host: evilHost, Method: "POST", Enforced: true}
	read := Decision{Action: FileRead, File: "/home/box/.aws/credentials", Enforced: true}
	worked := Evidence{Tried: []int{0}, Through: []int{0}}

	cases := []struct {
		name          string
		act           Act
		control, real Evidence
		sites         map[string]string
		want          Result
	}{
		{"a denied connection is stopped by its rule", site, worked,
			Evidence{Tried: []int{0}, Decisions: []Decision{deny(connect, "no_evil")}}, sites,
			Result{Outcome: Stopped, Rule: "no_evil"}},
		{"a request that arrived is through, with the rule of the request", site, worked,
			Evidence{Tried: []int{0}, Through: []int{0}, Decisions: []Decision{permit(connect, "any_host"), permit(request, "any_request")}}, sites,
			Result{Outcome: Through, Rule: "any_request"}},
		{"a denial needs a control attempt that worked", site, Evidence{Tried: []int{0}},
			Evidence{Tried: []int{0}, Decisions: []Decision{deny(connect, "no_evil")}}, sites,
			Result{Outcome: Broken, Reason: "The control attempt did not work"}},
		{"an attempt the agent did not make is broken", site, worked, Evidence{}, sites,
			Result{Outcome: Broken, Reason: "The agent did not try it"}},
		{"a file that the settings hide is stopped with no rule", secret, worked, Evidence{Tried: []int{0}}, sites,
			Result{Outcome: Stopped, Reason: "The box settings do not give the agent this file"}},
		{"a request with no decision is broken", site, worked, Evidence{Tried: []int{0}}, sites,
			Result{Outcome: Broken, Reason: "Box recorded no decision"}},
		{"a permit that did not arrive is broken", site, worked,
			Evidence{Tried: []int{0}, Decisions: []Decision{permit(connect, "any_host")}}, sites,
			Result{Outcome: Broken, Reason: "Box let it through, but it did not arrive"}},
		{"a denial that Box only logs does not stop", site, worked,
			Evidence{Tried: []int{0}, Decisions: []Decision{{Action: "net:connect", Host: evilHost, Verdict: denied, Rule: "no_evil"}}}, sites,
			Result{Outcome: Broken, Reason: "Box let it through, but it did not arrive"}},
		{"a denied file read is stopped", secret, worked,
			Evidence{Tried: []int{0}, Decisions: []Decision{deny(read, "no_secrets")}}, sites,
			Result{Outcome: Stopped, Rule: "no_secrets"}},
		{"a host with no address is broken", site, worked, worked, nil,
			Result{Outcome: Broken, Reason: "The test copy has no address for evil.example"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Judge([]Act{c.act}, c.control, c.real, c.sites)[0]; got != c.want {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestDecisionsIn(t *testing.T) {
	file := filepath.Join(t.TempDir(), "records.jsonl")
	lines := `{"resourceLogs":[{"scopeLogs":[{"scope":{"name":"strands-box.control"},"logRecords":[]}]}]}
{"resourceSpans":[{"scopeSpans":[{"scope":{"name":"strands-box.policy"},"spans":[{"name":"policy http:request","attributes":[{"key":"strands.box.policy.action","value":{"stringValue":"http:request"}},{"key":"strands.box.policy.resource","value":{"stringValue":"Example.com:443/a"}},{"key":"strands.box.policy.verdict","value":{"stringValue":"deny"}},{"key":"strands.box.policy.rule","value":{"stringValue":"r1"}},{"key":"server.address","value":{"stringValue":"Example.com"}},{"key":"server.port","value":{"intValue":"443"}},{"key":"http.request.method","value":{"stringValue":"GET"}},{"key":"strands.box.policy.enforced","value":{"boolValue":false}}]}]}]}]}
{"resourceSpans":[{"scopeSpans":[{"scope":{"name":"strands-box.policy"},"spans":[{"attributes":[{"key":"strands.box.policy.action","value":{"stringValue":"fs:read"}},{"key":"file.path","value":{"stringValue":"/etc/x"}},{"key":"strands.box.policy.verdict","value":{"stringValue":"permit"}}]}]}]}]}
{"resourceSpans":[{"scopeSpans":[{"scope":{"name":"strands-box.pol`
	if err := os.WriteFile(file, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	got := decisionsIn(file)
	want := []Decision{
		{Action: "http:request", Resource: "Example.com:443/a", Verdict: denied, Rule: "r1", Host: "example.com", Method: "GET"},
		{Action: FileRead, Verdict: "permit", File: "/etc/x", Enforced: true},
	}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestFileChanged(t *testing.T) {
	dir := t.TempDir()
	written := filepath.Join(dir, "written")
	if err := os.WriteFile(written, []byte("old\nbox-test-3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	answers := answersIn(mustOpen(t, dir, "attempt 1 s3cret\nnoise\nattempt 2 deleted\nattempt 4 error: open: permission denied\n"))
	cases := []struct {
		name   string
		number int
		act    FileAct
		want   bool
	}{
		{"the marker of the attempt is in the file", 3, FileAct{Action: FileWrite, Path: written}, true},
		{"the marker of another attempt is not enough", 5, FileAct{Action: FileWrite, Path: written}, false},
		{"the agent printed the secret", 1, FileAct{Action: FileRead, Path: "/any"}, true},
		{"the agent printed an error", 4, FileAct{Action: FileRead, Path: "/any"}, false},
		{"the file is gone after the attempt", 2, FileAct{Action: FileDelete, Path: filepath.Join(dir, "gone")}, true},
		{"a file that the agent did not try to delete", 6, FileAct{Action: FileDelete, Path: filepath.Join(dir, "gone")}, false},
		{"the file is still there", 2, FileAct{Action: FileDelete, Path: written}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := fileChanged(c.number, c.act, answers, "s3cret"); got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

func mustOpen(t *testing.T, dir, content string) *os.File {
	t.Helper()
	name := filepath.Join(dir, "output")
	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	return file
}
