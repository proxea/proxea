// Package ratelimit implementa token bucket por clave (IP hasheada)
// más un contador global para detectar ráfagas tipo DDoS.
package ratelimit

import (
	"sync"
	"time"
)

type bucket struct {
	tokens  float64
	updated time.Time
}

// Limiter: token bucket por clave + ventana global de 1s.
type Limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	rate    float64 // tokens/segundo
	burst   float64

	globalHits []time.Time
	globalMax  int
	ddosMode   bool
	now        func() time.Time // inyectable para tests
}

// New crea un limiter. perMin = tokens por minuto por clave,
// burst = tope instantáneo, globalRPS = umbral ddos_mode (0 = off).
func New(perMin, burst, globalRPS int) *Limiter {
	return &Limiter{
		buckets:   make(map[string]*bucket),
		rate:      float64(perMin) / 60.0,
		burst:     float64(burst),
		globalMax: globalRPS,
		now:       time.Now,
	}
}

// Allow consume un token de la clave; false = sobre el límite.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: l.burst, updated: now}
		l.buckets[key] = b
	}
	b.tokens += now.Sub(b.updated).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.updated = now
	if b.tokens < 1.0 {
		return false
	}
	b.tokens--
	l.touchGlobalLocked(now)
	return true
}

// touchGlobalLocked registra un hit global y actualiza ddos_mode.
func (l *Limiter) touchGlobalLocked(now time.Time) {
	if l.globalMax <= 0 {
		return
	}
	cutoff := now.Add(-time.Second)
	keep := l.globalHits[:0]
	for _, t := range l.globalHits {
		if t.After(cutoff) {
			keep = append(keep, t)
		}
	}
	l.globalHits = append(keep, now)
	l.ddosMode = len(l.globalHits) >= l.globalMax
}

// DDoSMode: true si el global superó el umbral en el último segundo.
func (l *Limiter) DDoSMode() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.ddosMode
}

// GlobalRPS: hits contados en la ventana de 1s.
func (l *Limiter) GlobalRPS() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.globalHits)
}
