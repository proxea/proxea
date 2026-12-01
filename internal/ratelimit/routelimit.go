// RouteLimiter: token bucket por (regla, IP) para reglas del
// control tipo rate:N/min. Clave "ruleID|ip". Se auto-limpia:
// entradas sin actividad en 10min expiran; tope duro de 10k
// entradas con desalojo del más viejo (LRU simple).
package ratelimit

import (
	"sync"
	"time"
)

const (
	routeMaxEntries = 10000
	routeTTL        = 10 * time.Minute
)

type routeBucket struct {
	tokens   float64
	updated  time.Time // última recarga de tokens
	lastSeen time.Time // para expiración LRU
}

// RouteLimiter limita por clave compuesta con tasa variable
// (cada regla trae su propio N/min).
type RouteLimiter struct {
	mu      sync.Mutex
	buckets map[string]*routeBucket
	now     func() time.Time // inyectable para tests
	calls   int              // barrido amortizado: 1 de cada 256 llamadas
}

func NewRouteLimiter() *RouteLimiter {
	return &RouteLimiter{
		buckets: make(map[string]*routeBucket),
		now:     time.Now,
	}
}

// Allow consume un token de la clave a ritmo perMin tokens/minuto.
// El burst es N (una ráfaga puede gastar el minuto entero de golpe,
// como un bucket estándar). false = sobre el límite.
func (l *RouteLimiter) Allow(key string, perMin int) bool {
	if perMin <= 0 {
		return true // regla sin tasa → no limita
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.calls++
	if l.calls%256 == 0 || len(l.buckets) >= routeMaxEntries {
		l.sweepLocked(now)
	}

	b, ok := l.buckets[key]
	if !ok {
		b = &routeBucket{tokens: float64(perMin), updated: now}
		l.buckets[key] = b
	}
	b.lastSeen = now
	burst := float64(perMin)
	b.tokens += now.Sub(b.updated).Minutes() * float64(perMin)
	if b.tokens > burst {
		b.tokens = burst
	}
	b.updated = now
	if b.tokens < 1.0 {
		return false
	}
	b.tokens--
	return true
}

// sweepLocked borra entradas expiradas; si aún queda sobre el tope,
// desaloja las más viejas por lastSeen (LRU aproximado).
func (l *RouteLimiter) sweepLocked(now time.Time) {
	cutoff := now.Add(-routeTTL)
	for k, b := range l.buckets {
		if b.lastSeen.Before(cutoff) {
			delete(l.buckets, k)
		}
	}
	for len(l.buckets) >= routeMaxEntries {
		// desalojo del menos visto; O(n) pero solo al llegar al tope
		var oldK string
		var oldT time.Time
		for k, b := range l.buckets {
			if oldK == "" || b.lastSeen.Before(oldT) {
				oldK, oldT = k, b.lastSeen
			}
		}
		if oldK == "" {
			return
		}
		delete(l.buckets, oldK)
	}
}

// Len: entradas vivas (tests/métricas).
func (l *RouteLimiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}
