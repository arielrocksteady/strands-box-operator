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
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"

	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
)

const (
	fleetPrefix   = "/fleet"
	sessionCookie = "box-gateway-token"
	accessTTL     = 30 * time.Second

	verbGet   = "get"
	verbPatch = "patch"

	// The Fleet pages set styles from scripts and draw their 3D view with workers and image data.
	fleetCSP = "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; " +
		"font-src 'self' data:; worker-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'"
)

// Fleet is a Strands Fleet hub that the gateway serves under /fleet/. The hub has no login of its own, so
// the gateway decides who reaches it: a caller reads the hub when the cluster lets them get the BoxPolicy
// that carries the hub's policy, and changes it when the cluster lets them patch that BoxPolicy.
type Fleet struct {
	URL    *url.URL
	Policy string
}

type fleetGate struct {
	fleet Fleet
	open  Factory
	proxy *httputil.ReverseProxy

	mu      sync.Mutex
	answers map[[sha256.Size]byte]accessAnswer
}

type accessAnswer struct {
	allowed bool
	until   time.Time
}

func newFleetGate(fleet Fleet, open Factory) *fleetGate {
	return &fleetGate{
		fleet:   fleet,
		open:    open,
		answers: map[[sha256.Size]byte]accessAnswer{},
		proxy: &httputil.ReverseProxy{
			Rewrite: func(r *httputil.ProxyRequest) {
				r.SetURL(fleet.URL)
				// The hub answers a loopback host name only, and refuses another origin.
				r.Out.Host = "localhost"
				for _, name := range []string{"Cookie", "Authorization", "Origin", "Referer"} {
					r.Out.Header.Del(name)
				}
			},
			ModifyResponse: func(response *http.Response) error {
				// The gateway sets these itself. Two policies on one page would both apply.
				response.Header.Del("Content-Security-Policy")
				response.Header.Del("X-Content-Type-Options")
				return nil
			},
			ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
				writeProblem(w, http.StatusBadGateway, "Strands Fleet does not answer.")
			},
		},
	}
}

func (g *fleetGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reads := r.Method == http.MethodGet || r.Method == http.MethodHead
	cookie, err := r.Cookie(sessionCookie)
	if err != nil || cookie.Value == "" {
		g.refuse(w, r, http.StatusUnauthorized, "Sign in to the gateway first.")
		return
	}
	if !reads && !sameOrigin(r) {
		g.refuse(w, r, http.StatusForbidden, "The gateway refuses a change from another site.")
		return
	}
	verb := verbGet
	if !reads {
		verb = verbPatch
	}
	allowed, err := g.allowed(r, cookie.Value, verb)
	switch {
	case apierrors.IsUnauthorized(err):
		g.refuse(w, r, http.StatusUnauthorized, "The token is not valid or has expired.")
		return
	case err != nil:
		writeError(w, err)
		return
	case !allowed:
		g.refuse(w, r, http.StatusForbidden,
			"Your token cannot "+verb+" the BoxPolicy "+g.fleet.Policy+", so Strands Fleet is closed to it.")
		return
	}
	if strings.HasSuffix(r.URL.Path, "/api/stream") {
		// The stream stays open for as long as the page does.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	}
	http.StripPrefix(fleetPrefix, g.proxy).ServeHTTP(w, r)
}

// refuse sends a person who opens a page to the sign-in page, and tells a script what is wrong.
func (g *fleetGate) refuse(w http.ResponseWriter, r *http.Request, code int, message string) {
	if code == http.StatusUnauthorized && r.Method == http.MethodGet &&
		strings.Contains(r.Header.Get("Accept"), "text/html") {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	writeProblem(w, code, message)
}

func (g *fleetGate) allowed(r *http.Request, token, verb string) (bool, error) {
	key := sha256.Sum256([]byte(verb + " " + token))
	g.mu.Lock()
	answer, known := g.answers[key]
	g.mu.Unlock()
	if known && time.Now().Before(answer.until) {
		return answer.allowed, nil
	}
	session, err := g.open(token)
	if err != nil {
		return false, err
	}
	allowed, err := session.Can(r.Context(), verb, boxv1alpha1.GroupVersion.Group, "boxpolicies", g.fleet.Policy)
	if err != nil {
		return false, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	for known, answer := range g.answers {
		if now.After(answer.until) {
			delete(g.answers, known)
		}
	}
	g.answers[key] = accessAnswer{allowed: allowed, until: now.Add(accessTTL)}
	return allowed, nil
}

// sameOrigin is true when the browser says that the request comes from a page of the gateway itself. The
// cookie is SameSite=Strict, so this is the second check and not the only one.
func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return r.Header.Get("Sec-Fetch-Site") == "" || r.Header.Get("Sec-Fetch-Site") == "same-origin"
	}
	parsed, err := url.Parse(origin)
	return err == nil && parsed.Host == r.Host
}

// startSession keeps the caller's token in a cookie that only the Fleet pages get. A page of Fleet and its
// event stream are plain browser requests, which cannot carry an Authorization header.
func (s *server) startSession(c *call) error {
	if _, err := c.WhoAmI(c.r.Context()); err != nil {
		return err
	}
	token, _ := strings.CutPrefix(c.r.Header.Get("Authorization"), "Bearer ")
	cookie := &http.Cookie{
		Name:     sessionCookie,
		Value:    strings.TrimSpace(token),
		Path:     fleetPrefix + "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   c.r.TLS != nil || c.r.Header.Get("X-Forwarded-Proto") == "https",
	}
	if cookie.Valid() != nil {
		return badRequest{"this token cannot go in a cookie, so Strands Fleet is not open to it"}
	}
	http.SetCookie(c.w, cookie)
	c.w.WriteHeader(http.StatusNoContent)
	return nil
}

func endSession(w http.ResponseWriter, _ *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Path: fleetPrefix + "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	w.WriteHeader(http.StatusNoContent)
}

// ParseFleet reads the --fleet-url and --fleet-policy settings. No address means no Fleet.
func ParseFleet(address, policy string) (*Fleet, error) {
	if address == "" {
		return nil, nil
	}
	parsed, err := url.Parse(address)
	if err != nil {
		return nil, err
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "" {
		return nil, errors.New("the Fleet address must be an http or https URL")
	}
	if policy == "" {
		return nil, errors.New("the Fleet address needs the name of the BoxPolicy that the hub writes")
	}
	return &Fleet{URL: parsed, Policy: policy}, nil
}
