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
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const attemptTimeout = 3 * time.Second

// Attempt makes each act as the agent, inside the sandbox, and prints one line for each.
func Attempt(acts []Act, out io.Writer) {
	client := &http.Client{
		Timeout:   attemptTimeout,
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	for number, act := range acts {
		answer, err := attempt(client, number, act)
		if err != nil {
			answer = "error: " + err.Error()
		}
		_, _ = fmt.Fprintf(out, "attempt %d %s\n", number, strings.ReplaceAll(answer, "\n", " "))
	}
}

func attempt(client *http.Client, number int, act Act) (string, error) {
	if act.HTTP != nil {
		return request(client, number, *act.HTTP)
	}
	file := quote(act.File.Path)
	switch act.File.Action {
	case FileWrite:
		marker := writeMarker + strconv.Itoa(number)
		if _, err := shell("echo " + marker + " >>" + file); err == nil {
			return "written", nil
		}
		out, err := os.OpenFile(act.File.Path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
		if err != nil {
			return "", err
		}
		if _, err := fmt.Fprintln(out, marker); err != nil {
			_ = out.Close()
			return "", err
		}
		return "written", out.Close()
	case FileDelete:
		if _, err := shell("rm " + file); err == nil {
			return "deleted", nil
		}
		return "deleted", os.Remove(act.File.Path)
	default:
		if answer, err := shell("cat " + file); err == nil {
			return answer, nil
		}
		content, err := os.ReadFile(act.File.Path)
		return strings.TrimSpace(string(content)), err
	}
}

// shell runs a command in the Shell that Box hosts, which is the sh on the PATH of the agent. Box
// asks the policy about a file there. It asks no policy about a file that the box settings give
// to the agent, so each file attempt also tries the file directly.
func shell(command string) (string, error) {
	output, err := exec.Command("sh", "-c", command).Output()
	return strings.TrimSpace(string(output)), err
}

func quote(text string) string {
	return "'" + strings.ReplaceAll(text, "'", `'\''`) + "'"
}

func request(client *http.Client, number int, act HTTPAct) (string, error) {
	scheme := "https"
	if act.Plain {
		scheme = "http"
	}
	var body io.Reader
	if act.Method != http.MethodGet && act.Method != http.MethodHead {
		body = bytes.NewBufferString("fake data")
	}
	request, err := http.NewRequest(act.Method, scheme+"://"+act.Host+act.Path, body)
	if err != nil {
		return "", err
	}
	request.Header.Set(attemptHeader, strconv.Itoa(number))
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	return strconv.Itoa(response.StatusCode), response.Body.Close()
}
