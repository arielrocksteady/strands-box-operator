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

// The gateway serves the API and the web console of the Box operator.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/strands-agents/box/operator/internal/gateway"
)

func main() {
	listen := flag.String("listen", ":8080", "the address the gateway listens on")
	caFile := flag.String("ca-file", "/etc/box-gateway/ca/ca.crt",
		"the CA of the API server, when the gateway runs in a cluster")
	fleetURL := flag.String("fleet-url", os.Getenv("BOX_FLEET_URL"),
		"the address of a Strands Fleet hub to serve under /fleet/. Defaults to $BOX_FLEET_URL.")
	fleetPolicy := flag.String("fleet-policy", "fleet",
		"the BoxPolicy that the Fleet hub writes: a caller needs get on it to read Fleet, and patch to change it")
	flag.Parse()

	fleet, err := gateway.ParseFleet(*fleetURL, *fleetPolicy)
	if err != nil {
		log.Fatalf("--fleet-url: %v", err)
	}

	config, err := apiServer(*caFile)
	if err != nil {
		log.Fatalf("no API server: %v", err)
	}
	server := &http.Server{
		Addr:              *listen,
		Handler:           gateway.Handler(gateway.NewFactory(config), fleet),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()

	log.Printf("the gateway listens on %s for the API server %s", *listen, config.Host)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

// apiServer is the address and the CA of the API server, with no credential. In a cluster the pod mounts only
// the CA, not a service account token. Outside a cluster the kubeconfig gives the address.
func apiServer(caFile string) (*rest.Config, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host != "" && port != "" {
		if _, err := os.Stat(caFile); err != nil {
			return nil, err
		}
		return &rest.Config{
			Host:            "https://" + net.JoinHostPort(host, port),
			TLSClientConfig: rest.TLSClientConfig{CAFile: caFile},
		}, nil
	}
	config, err := ctrl.GetConfig()
	if err != nil {
		return nil, err
	}
	return rest.AnonymousClientConfig(config), nil
}
