package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

// runBackendCmd serves the fixed-size, zero-application-work upstream used
// by every scenario. Keeping the backend deliberately trivial makes the
// comparison about proxy and inspection overhead rather than application work.
func runBackendCmd(args []string) error {
	fs := flag.NewFlagSet("backend", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:18080", "listen address")
	bodyBytes := fs.Int("body-bytes", 128, "fixed JSON response body size in bytes")
	connStats := fs.Bool("conn-stats", false, "expose /__bench_conn_stats for connection-reuse diagnostics")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *bodyBytes < 24 {
		return fmt.Errorf("body-bytes must be at least 24")
	}

	var requests, newConnections atomic.Int64
	body := fixedJSONBody(*bodyBytes)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if *connStats {
			requests.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		// The benchmark is not a cache test. no-store keeps an operator who
		// experiments with cache_enabled honest about what is being measured.
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(body)
	})
	if *connStats {
		mux.HandleFunc("/__bench_conn_stats", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]int64{
				"requests":        requests.Load(),
				"new_connections": newConnections.Load(),
			})
		})
	}

	srv := &http.Server{
		Addr:              *listen,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if *connStats {
		srv.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				newConnections.Add(1)
			}
		}
	}
	log.Printf("proxea-bench backend listening on %s (%d-byte body)", *listen, len(body))
	return srv.ListenAndServe()
}

// fixedJSONBody returns exactly size bytes of deterministic valid JSON.
func fixedJSONBody(size int) []byte {
	prefix := []byte(`{"ok":true,"data":"`)
	suffix := []byte(`"}`)
	body := make([]byte, 0, size)
	body = append(body, prefix...)
	for len(body) < size-len(suffix) {
		body = append(body, 'x')
	}
	body = append(body, suffix...)
	return body[:size]
}
