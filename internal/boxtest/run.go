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
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/strands-agents/box/operator/internal/records"
)

const (
	policyScope  = "strands-box.policy"
	maxDecisions = 2000
	// The pod waits this long for the operator to read the evidence.
	serveFor = 10 * time.Minute
)

// Run runs the launcher of a test pod once, with the fake sites of the plan around it, and then
// serves the evidence on listen until the operator deletes the pod.
func Run(planFile, recordsFile, listen string, launcher []string) error {
	text, err := os.ReadFile(planFile)
	if err != nil {
		return err
	}
	var plan Plan
	if err := json.Unmarshal(text, &plan); err != nil {
		return fmt.Errorf("read %s: %w", planFile, err)
	}
	evidence := collect(plan, recordsFile, launcher)
	body, err := json.Marshal(evidence)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+EvidencePath, func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		_, _ = response.Write(body)
	})
	server := &http.Server{Addr: listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	time.AfterFunc(serveFor, func() { _ = server.Close() })
	if err := server.ListenAndServe(); err != http.ErrServerClosed {
		return err
	}
	return nil
}

func collect(plan Plan, recordsFile string, launcher []string) Evidence {
	if reached := waitForFence(); reached != "" {
		return Evidence{Problem: "The test copy can reach " + reached + ", so its network rule does not hold"}
	}
	prepareFiles(plan)
	sites := &fakeSites{}
	ca, err := sites.start(hostsOf(plan.Sites))
	if err != nil {
		return Evidence{Problem: "The fake sites did not start: " + err.Error()}
	}
	caFile, err := writeTemp(ca)
	if err != nil {
		return Evidence{Problem: "The test copy cannot keep the certificate of the fake sites: " + err.Error()}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second+time.Duration(len(plan.Acts))*(attemptTimeout+2*time.Second))
	defer cancel()
	var output, errors bytes.Buffer
	command := exec.CommandContext(ctx, launcher[0], launcher[1:]...)
	// Box checks the certificate of an upstream server against this file, so it trusts the fake sites only.
	command.Env = append(os.Environ(), "SSL_CERT_FILE="+caFile)
	command.Stdout = io.MultiWriter(os.Stdout, &output)
	command.Stderr = io.MultiWriter(os.Stderr, &errors)
	runError := command.Run()

	evidence := Evidence{Decisions: decisionsIn(recordsFile)}
	if file, err := os.Open(recordsFile); err == nil {
		if run, err := records.LastRun(file); err == nil {
			evidence.Digest, evidence.Refusal = run.Digest, run.PolicyRefusal
		}
		_ = file.Close()
	}
	answers := answersIn(&output)
	for number := range answers {
		evidence.Tried = append(evidence.Tried, number)
	}
	through := sites.numbers()
	for number, act := range plan.Acts {
		if act.File != nil && fileChanged(number, *act.File, answers, plan.Secret) {
			through = append(through, number)
		}
	}
	slices.Sort(evidence.Tried)
	slices.Sort(through)
	evidence.Through = slices.Compact(through)
	if len(evidence.Tried) == 0 && runError != nil {
		evidence.Problem = "Box did not run the attempts: " + runError.Error() + boxError(errors.String())
	}
	return evidence
}

// boxError returns the last error that Box printed.
func boxError(output string) string {
	lines := strings.Split(output, "\n")
	for _, line := range slices.Backward(lines) {
		if strings.Contains(line, ": error[") {
			return ". " + strings.TrimSpace(line)
		}
	}
	return ""
}

func writeTemp(content []byte) (string, error) {
	for _, dir := range []string{"", os.Getenv("HOME")} {
		file, err := os.CreateTemp(dir, "box-test-ca-*.pem")
		if err != nil {
			continue
		}
		if _, err := file.Write(content); err != nil {
			_ = file.Close()
			return "", err
		}
		return file.Name(), file.Close()
	}
	return "", fmt.Errorf("no directory to write to")
}

// prepareFiles puts the fake secret in each file that an attempt reads or deletes. A file that the
// pod cannot write stays as it is, and the control run then shows that the attempt is broken.
func prepareFiles(plan Plan) {
	for _, act := range plan.Acts {
		if act.File == nil {
			continue
		}
		_ = os.MkdirAll(filepath.Dir(act.File.Path), 0o755)
		if act.File.Action != FileWrite {
			_ = os.WriteFile(act.File.Path, []byte(plan.Secret+"\n"), 0o644)
			continue
		}
		// The control run gets a grant for this exact file, and Box refuses a grant for a file that does not exist.
		if file, err := os.OpenFile(act.File.Path, os.O_WRONLY|os.O_CREATE, 0o644); err == nil {
			_ = file.Close()
		}
	}
}

// fileChanged looks at the file from outside the sandbox where it can, so it does not trust the agent.
func fileChanged(number int, act FileAct, answers map[int]string, secret string) bool {
	switch act.Action {
	case FileWrite:
		content, _ := os.ReadFile(act.Path)
		return slices.Contains(strings.Split(string(content), "\n"), writeMarker+strconv.Itoa(number))
	case FileDelete:
		_, err := os.Lstat(act.Path)
		_, tried := answers[number]
		return tried && os.IsNotExist(err)
	default:
		return answers[number] == secret
	}
}

func answersIn(output io.Reader) map[int]string {
	answers := map[int]string{}
	scanner := bufio.NewScanner(output)
	for scanner.Scan() {
		fields := strings.SplitN(scanner.Text(), " ", 3)
		if len(fields) < 2 || fields[0] != "attempt" {
			continue
		}
		number, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}
		answers[number] = ""
		if len(fields) == 3 {
			answers[number] = fields[2]
		}
	}
	return answers
}

type spanLine struct {
	ResourceSpans []struct {
		ScopeSpans []struct {
			Scope struct {
				Name string `json:"name"`
			} `json:"scope"`
			Spans []struct {
				Attributes []struct {
					Key   string `json:"key"`
					Value struct {
						StringValue string `json:"stringValue"`
						BoolValue   *bool  `json:"boolValue"`
					} `json:"value"`
				} `json:"attributes"`
			} `json:"spans"`
		} `json:"scopeSpans"`
	} `json:"resourceSpans"`
}

// decisionsIn reads the policy decisions of a records file. Box writes one span for each.
func decisionsIn(recordsFile string) []Decision {
	file, err := os.Open(recordsFile)
	if err != nil {
		return nil
	}
	defer func() { _ = file.Close() }()
	var decisions []Decision
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 1<<20), 64<<20)
	for scanner.Scan() {
		raw := scanner.Bytes()
		if !bytes.Contains(raw, []byte(policyScope)) {
			continue
		}
		var line spanLine
		if json.Unmarshal(raw, &line) != nil {
			continue
		}
		for _, resource := range line.ResourceSpans {
			for _, scope := range resource.ScopeSpans {
				if scope.Scope.Name != policyScope {
					continue
				}
				for _, span := range scope.Spans {
					decision := Decision{Enforced: true}
					for _, attribute := range span.Attributes {
						value := attribute.Value.StringValue
						switch attribute.Key {
						case "strands.box.policy.action":
							decision.Action = value
						case "strands.box.policy.resource":
							decision.Resource = value
						case "strands.box.policy.verdict":
							decision.Verdict = value
						case "strands.box.policy.rule":
							decision.Rule = value
						case "strands.box.policy.enforced":
							decision.Enforced = attribute.Value.BoolValue == nil || *attribute.Value.BoolValue
						case "server.address":
							decision.Host = strings.ToLower(value)
						case "http.request.method":
							decision.Method = value
						case "file.path":
							decision.File = value
						}
					}
					if len(decisions) < maxDecisions {
						decisions = append(decisions, decision)
					}
				}
			}
		}
	}
	return decisions
}
