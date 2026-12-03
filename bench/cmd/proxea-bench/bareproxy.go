package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"
)

// runBareProxyCmd is the intentionally featureless httputil reverse proxy
// comparator. It does not inspect, score, audit, scrub, rate-limit or cache:
// it is the baseline the issue asks edge overhead to be compared against.
func runBareProxyCmd(args []string) error {
	fs := flag.NewFlagSet("bare-proxy", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:18081", "listen address")
	backendRaw := fs.String("backend", "http://127.0.0.1:18080", "backend URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	backend, err := url.Parse(*backendRaw)
	if err != nil || backend.Scheme == "" || backend.Host == "" {
		return fmt.Errorf("invalid backend URL %q", *backendRaw)
	}

	rp := &httputil.ReverseProxy{
		Director: func(r *http.Request) {
			r.URL.Scheme = backend.Scheme
			r.URL.Host = backend.Host
			r.Host = backend.Host
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "bare proxy upstream error", http.StatusBadGateway)
		},
	}

	srv := &http.Server{
		Addr:              *listen,
		Handler:           rp,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("proxea-bench bare proxy listening on %s → %s", *listen, backend)
	return srv.ListenAndServe()
}
