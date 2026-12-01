// Package geoip consulta GeoLite2 (country + ASN). Sin DB cargada
// opera en modo abierto: nunca bloquea, solo deja de enriquecer.
package geoip

import (
	"net"
	"sync"

	"github.com/oschwald/geoip2-golang"
)

// Lookup devuelve (countryISO, asnOrg, ok). ok=false si no hay DB
// o la IP no resuelve — los callers NO deben bloquear por eso.
type Resolver struct {
	mu     sync.RWMutex
	city   *geoip2.Reader
	asn    *geoip2.Reader
	loaded bool
}

// Open carga los .mmdb. cityPath puede ser Country o City; asnPath el ASN db.
// Vacío → resolver no-op (dev sin DB).
func Open(cityPath, asnPath string) (*Resolver, error) {
	r := &Resolver{}
	if cityPath != "" {
		c, err := geoip2.Open(cityPath)
		if err != nil {
			return nil, err
		}
		r.city = c
	}
	if asnPath != "" {
		a, err := geoip2.Open(asnPath)
		if err != nil {
			if r.city != nil {
				r.city.Close()
			}
			return nil, err
		}
		r.asn = a
	}
	r.loaded = r.city != nil || r.asn != nil
	return r, nil
}

// Lookup: country ISO-2 y descripción ASN. ok=false sin datos.
func (r *Resolver) Lookup(ipStr string) (country, asn string, ok bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if !r.loaded {
		return "", "", false
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return "", "", false
	}
	if r.city != nil {
		if rec, err := r.city.Country(ip); err == nil && rec != nil {
			country = rec.Country.IsoCode
		}
	}
	if r.asn != nil {
		if rec, err := r.asn.ASN(ip); err == nil && rec != nil {
			asn = rec.AutonomousSystemOrganization
		}
	}
	return country, asn, country != "" || asn != ""
}

// Loaded reporta si hay DB utilizable.
func (r *Resolver) Loaded() bool { return r.loaded }

func (r *Resolver) Close() {
	if r.city != nil {
		r.city.Close()
	}
	if r.asn != nil {
		r.asn.Close()
	}
}
