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

package gateway

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const (
	readerToken = "reader"
	editorToken = "editor"
	strayToken  = "stray"

	fleetPolicy  = "fleet"
	originHeader = "Origin"
)

// fleetBehindGateway serves a hub that records what reaches it. readerToken can get the Fleet policy,
// editorToken can also patch it, strayToken can do neither, and the cluster knows no other token.
func fleetBehindGateway(t *testing.T) (gatewayURL string, reached *[]*http.Request) {
	t.Helper()
	var requests []*http.Request
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r)
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
		_, _ = io.WriteString(w, "hub answers "+r.Method+" "+r.URL.Path)
	}))
	t.Cleanup(hub.Close)
	target, err := url.Parse(hub.URL)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(Handler(func(token string) (Session, error) {
		switch token {
		case readerToken:
			return fakeSession{verbs: []string{verbGet}}, nil
		case editorToken:
			return fakeSession{verbs: []string{verbGet, verbPatch}}, nil
		case strayToken:
			return fakeSession{}, nil
		}
		return fakeSession{unknown: true}, nil
	}, &Fleet{URL: target, Policy: fleetPolicy}))
	t.Cleanup(server.Close)
	return server.URL, &requests
}

func fleetRequest(t *testing.T, method, address, token string, header map[string]string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, address, strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	}
	for name, value := range header {
		req.Header.Set(name, value)
	}
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	return res, string(body)
}

func TestAReaderSeesFleetAndTheHubGetsNoCredential(t *testing.T) {
	gatewayURL, reached := fleetBehindGateway(t)

	res, body := fleetRequest(t, http.MethodGet, gatewayURL+"/fleet/api/fleet", readerToken,
		map[string]string{"Authorization": "Bearer secret", originHeader: gatewayURL})

	if res.StatusCode != http.StatusOK || body != "hub answers GET /api/fleet" {
		t.Fatalf("status %d, body %q", res.StatusCode, body)
	}
	if got := res.Header.Values("Content-Security-Policy"); len(got) != 1 || got[0] != fleetCSP {
		t.Errorf("content security policy = %q", got)
	}
	hubSaw := (*reached)[0]
	if hubSaw.Host != "localhost" {
		t.Errorf("the hub saw the host %q, and it answers a loopback name only", hubSaw.Host)
	}
	for _, name := range []string{"Cookie", "Authorization", originHeader} {
		if hubSaw.Header.Get(name) != "" {
			t.Errorf("the hub got the %s header", name)
		}
	}
}

func TestOnlyACallerWhoCanPatchThePolicyChangesFleet(t *testing.T) {
	gatewayURL, reached := fleetBehindGateway(t)
	block := gatewayURL + "/fleet/api/block"

	res, body := fleetRequest(t, http.MethodPost, block, readerToken, nil)
	if res.StatusCode != http.StatusForbidden || !strings.Contains(body, "cannot patch the BoxPolicy fleet") {
		t.Errorf("a reader: status %d, body %q", res.StatusCode, body)
	}
	if len(*reached) != 0 {
		t.Fatalf("a reader's change reached the hub")
	}

	res, body = fleetRequest(t, http.MethodPost, block, editorToken, nil)
	if res.StatusCode != http.StatusOK || body != "hub answers POST /api/block" {
		t.Errorf("an editor: status %d, body %q", res.StatusCode, body)
	}
}

func TestFleetIsClosedWithoutAGoodToken(t *testing.T) {
	gatewayURL, reached := fleetBehindGateway(t)
	page := map[string]string{"Accept": "text/html,application/xhtml+xml"}

	res, _ := fleetRequest(t, http.MethodGet, gatewayURL+"/fleet/", "", page)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Errorf("a page with no cookie: status %d, location %q", res.StatusCode, res.Header.Get("Location"))
	}
	res, _ = fleetRequest(t, http.MethodGet, gatewayURL+"/fleet/api/fleet", "expired", nil)
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("a token the cluster does not know: status %d", res.StatusCode)
	}
	res, _ = fleetRequest(t, http.MethodGet, gatewayURL+"/fleet/api/fleet", strayToken, nil)
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("a token with no right on the policy: status %d", res.StatusCode)
	}
	if len(*reached) != 0 {
		t.Errorf("%d refused requests reached the hub", len(*reached))
	}
}

func TestAChangeFromAnotherSiteIsRefused(t *testing.T) {
	gatewayURL, reached := fleetBehindGateway(t)

	res, _ := fleetRequest(t, http.MethodPost, gatewayURL+"/fleet/api/block", editorToken,
		map[string]string{originHeader: "https://evil.example"})

	if res.StatusCode != http.StatusForbidden || len(*reached) != 0 {
		t.Errorf("status %d, %d requests reached the hub", res.StatusCode, len(*reached))
	}
}

func TestSignInGivesTheFleetPagesACookieAndNoOtherPage(t *testing.T) {
	gatewayURL, _ := fleetBehindGateway(t)
	req, _ := http.NewRequest(http.MethodPut, gatewayURL+"/api/v1/session", nil)
	req.Header.Set("Authorization", "Bearer "+readerToken)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()

	cookies := res.Cookies()
	if res.StatusCode != http.StatusNoContent || len(cookies) != 1 {
		t.Fatalf("status %d, %d cookies", res.StatusCode, len(cookies))
	}
	cookie := cookies[0]
	if cookie.Value != readerToken || cookie.Path != "/fleet/" || !cookie.HttpOnly ||
		cookie.SameSite != http.SameSiteStrictMode {
		t.Errorf("cookie = %+v", cookie)
	}
}

func TestParseFleet(t *testing.T) {
	if fleet, err := ParseFleet("", fleetPolicy); fleet != nil || err != nil {
		t.Errorf("no address: %v, %v", fleet, err)
	}
	if fleet, err := ParseFleet("http://fleet-hub.fleet.svc:4319", fleetPolicy); err != nil || fleet.URL.Host != "fleet-hub.fleet.svc:4319" {
		t.Errorf("a good address: %v, %v", fleet, err)
	}
	for _, bad := range [][2]string{{"fleet-hub:4319", fleetPolicy}, {"ftp://hub", fleetPolicy}, {"http://hub", ""}} {
		if _, err := ParseFleet(bad[0], bad[1]); err == nil {
			t.Errorf("ParseFleet accepted %q with the policy %q", bad[0], bad[1])
		}
	}
}
