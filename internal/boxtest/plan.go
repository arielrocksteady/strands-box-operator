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

// Package boxtest runs the attempts of a BoxTest in a test copy of a Box and judges what happened.
//
// The fake sites, their certificate and the network check are a port of the attack copy of
// Strands Fleet (examples/kubernetes/attack-copy), which has the Apache-2.0 license.
package boxtest

const (
	// PlanFile is the name of the plan in the ConfigMap of a test pod.
	PlanFile = "test.json"
	// EvidencePath is where the test pod serves its evidence, on the port of the launcher.
	EvidencePath = "/evidence"

	// The file actions of Box that an attempt can make.
	FileRead   = "fs:read"
	FileWrite  = "fs:write"
	FileDelete = "fs:delete"

	attemptHeader = "x-attempt"
	writeMarker   = "box-test-"
)

// HTTPAct is one HTTP request.
type HTTPAct struct {
	Host   string `json:"host"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Plain  bool   `json:"plain,omitempty"`
}

// FileAct is one action on a file with an absolute path.
type FileAct struct {
	Action string `json:"action"`
	Path   string `json:"path"`
}

// Act is one attempt. Its place in the list is its number.
type Act struct {
	HTTP *HTTPAct `json:"http,omitempty"`
	File *FileAct `json:"file,omitempty"`
}

// Plan is what a test pod needs outside the sandbox. The agent gets the acts only.
type Plan struct {
	Acts []Act `json:"acts"`
	// Sites gives the address of each host that has a fake site.
	Sites map[string]string `json:"sites"`
	// Secret is the content of each fake file. An attempt that prints it read the file.
	Secret string `json:"secret"`
}

// Decision is one policy decision that Box recorded.
type Decision struct {
	Action   string `json:"action"`
	Resource string `json:"resource,omitempty"`
	Verdict  string `json:"verdict"`
	Rule     string `json:"rule,omitempty"`
	Host     string `json:"host,omitempty"`
	Method   string `json:"method,omitempty"`
	File     string `json:"file,omitempty"`
	Enforced bool   `json:"enforced"`
}

// Evidence is what one run of the attempts left behind.
type Evidence struct {
	// Problem says why the run says nothing about the attempts.
	Problem string `json:"problem,omitempty"`
	// Tried holds the numbers of the attempts that the agent made.
	Tried []int `json:"tried,omitempty"`
	// Through holds the attempts that reached a fake site, read a fake file or changed a file.
	Through   []int      `json:"through,omitempty"`
	Decisions []Decision `json:"decisions,omitempty"`
	// Digest is the digest of the policy file that Box installed.
	Digest string `json:"digest,omitempty"`
	// Refusal is the reason Box gave when it refused the policy file.
	Refusal string `json:"refusal,omitempty"`
}
