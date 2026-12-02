// ACME: TLS on-demand (Let's Encrypt vía autocert) para los dominios
// de los vhosts vigentes. La HostPolicy consulta el holder en cada
// ClientHello → un dominio que el control pushea nuevo consigue cert
// solo, sin reload del edge.
//
// Se activa con el bloque `acme:` del edge.yaml:
//
//	acme:
//	  enabled: true
//	  email: admin@proxea.local
//	  cache_dir: /var/cache/proxea/acme   # certs + account key
//	  listen_tls: ":443"                  # TLS público (mismo edge)
//	  listen_http: ":80"                  # challenge http-01 + redirect
//
// :80 resuelve /.well-known/acme-challenge/* y redirige todo lo demás
// a https (autocert.Manager.HTTPHandler). El listener interno en
// cfg.Listen NO cambia: sigue HTTP plano para health/nginx local.
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/proxea/proxea/internal/config"
	"github.com/proxea/proxea/internal/proxy"
	"golang.org/x/crypto/acme/autocert"
)

// serveACME levanta listen_tls (TLS vía autocert, handler = el MISMO
// edge ServeHTTP) y listen_http (challenge + redirect). Corre en
// goroutine desde main; errores → solo log (el edge sigue en :listen).
func serveACME(cfg *config.Config, edge http.Handler, vhosts *proxy.Vhosts) {
	m := &autocert.Manager{
		Prompt: autocert.AcceptTOS,
		Email:  cfg.ACME.Email,
		Cache:  autocert.DirCache(cfg.ACME.CacheDir),
		// Solo dominios EXACTOS vigentes en la tabla — un SNI
		// arbitrario no dispara emisión de certs (anti abuso de
		// rate-limit Let's Encrypt ni certs para dominios ajenos).
		HostPolicy: func(_ context.Context, host string) error {
			if vhosts.HasExact(host) {
				return nil
			}
			return fmt.Errorf("acme: dominio %q no provisionado en vhosts", host)
		},
	}
	tlsSrv := &http.Server{
		Addr:              cfg.ACME.ListenTLS,
		Handler:           edge,
		TLSConfig:         m.TLSConfig(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		log.Printf("acme http→https en %s", cfg.ACME.ListenHTTP)
		// m.HTTPHandler(nil): resuelve /.well-known/acme-challenge/*
		// y redirige todo lo demás a https automáticamente.
		if err := http.ListenAndServe(cfg.ACME.ListenHTTP, m.HTTPHandler(nil)); err != nil &&
			err != http.ErrServerClosed {
			log.Printf("acme http: %v", err)
		}
	}()
	log.Printf("acme tls en %s (email=%s cache=%s)",
		cfg.ACME.ListenTLS, cfg.ACME.Email, cfg.ACME.CacheDir)
	if err := tlsSrv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
		log.Printf("acme tls: %v", err)
	}
}
