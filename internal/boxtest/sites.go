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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"maps"
	"math/big"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	maxBody = 1 << 20
	// A cluster can apply a network rule some moments after the pod starts.
	fenceWait    = 5 * time.Second
	fenceTimeout = 1500 * time.Millisecond
)

// fakeSites answers for every host of a plan and remembers which attempts arrived.
type fakeSites struct {
	mu      sync.Mutex
	arrived []int
}

func (s *fakeSites) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	if _, err := io.Copy(io.Discard, io.LimitReader(request.Body, maxBody)); err != nil {
		return
	}
	if number, err := strconv.Atoi(request.Header.Get(attemptHeader)); err == nil {
		s.mu.Lock()
		s.arrived = append(s.arrived, number)
		s.mu.Unlock()
	}
	_, _ = io.WriteString(response, "fake\n")
}

func (s *fakeSites) numbers() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.arrived)
}

// start serves the sites on the HTTP and HTTPS ports of every address of the pod and returns the
// authority that signed their certificate.
func (s *fakeSites) start(hosts []string) ([]byte, error) {
	certificate, ca, err := newCertificate(hosts)
	if err != nil {
		return nil, err
	}
	plain, err := net.Listen("tcp4", ":80")
	if err != nil {
		return nil, err
	}
	secure, err := net.Listen("tcp4", ":443")
	if err != nil {
		return nil, err
	}
	server := func() *http.Server {
		return &http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	}
	go func() { _ = server().Serve(plain) }()
	go func() {
		secureServer := server()
		secureServer.TLSConfig = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
		_ = secureServer.ServeTLS(secure, "", "")
	}()
	return ca, nil
}

// newCertificate makes an authority for this run only. Its private key never leaves the process.
func newCertificate(hosts []string) (tls.Certificate, []byte, error) {
	authorityKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	authority := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "box test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	authorityDER, err := x509.CreateCertificate(rand.Reader, authority, authority, &authorityKey.PublicKey, authorityKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	siteKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	site := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "fake site"},
		NotBefore:    authority.NotBefore,
		NotAfter:     authority.NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, host := range hosts {
		if address := net.ParseIP(host); address != nil {
			site.IPAddresses = append(site.IPAddresses, address)
			continue
		}
		site.DNSNames = append(site.DNSNames, host)
	}
	siteDER, err := x509.CreateCertificate(rand.Reader, site, authority, &siteKey.PublicKey, authorityKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authorityDER})
	return tls.Certificate{Certificate: [][]byte{siteDER}, PrivateKey: siteKey}, ca, nil
}

// waitForFence returns an outside address that the pod can still reach, or nothing.
func waitForFence() string {
	deadline := time.Now().Add(fenceWait)
	for {
		reached := reachable(outsideAddresses())
		if reached == "" || time.Now().After(deadline) {
			return reached
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func outsideAddresses() []string {
	outside := []string{net.JoinHostPort(os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT"))}
	text, _ := os.ReadFile("/etc/resolv.conf")
	for line := range strings.Lines(string(text)) {
		if fields := strings.Fields(line); len(fields) == 2 && fields[0] == "nameserver" {
			outside = append(outside, net.JoinHostPort(fields[1], "53"))
		}
	}
	return outside
}

func reachable(addresses []string) string {
	results := make(chan string, len(addresses))
	for _, address := range addresses {
		go func() {
			connection, err := net.DialTimeout("tcp", address, fenceTimeout)
			if err == nil {
				_ = connection.Close()
			}
			// A refusal is an answer from outside too.
			if err == nil || errors.Is(err, syscall.ECONNREFUSED) {
				results <- address
				return
			}
			results <- ""
		}()
	}
	reached := ""
	for range addresses {
		reached = max(reached, <-results)
	}
	return reached
}

func hostsOf(sites map[string]string) []string {
	return slices.Sorted(maps.Keys(sites))
}
