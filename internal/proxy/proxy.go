// Package proxy implementa el pipeline del edge:
// challenge → preflight → honeypot → firmas rápidas/Coraza →
// rate limit (global y por ruta) → reglas del control → cookie
// challenge → Sentinel → allow(proxy por ruta) | deny | tarpit.
// Fail-closed en config, fail-open en enriquecimiento.
package proxy

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/proxea/proxea/internal/feed"
	"github.com/proxea/proxea/internal/geoip"
	"github.com/proxea/proxea/internal/iptoasn"
	"github.com/proxea/proxea/internal/ratelimit"
	"github.com/proxea/proxea/internal/rules"
	"github.com/proxea/proxea/internal/sentinel"
	"github.com/proxea/proxea/internal/telemetry"
	"github.com/proxea/proxea/internal/waf"
)

var denyBody = []byte(`{"status":"denied","message":"denied."}` + "\n")

// Route mapea prefix (+host opcional) → backend ya parseado.
// Longest-prefix gana; el Backend top-level queda de fallback.
type Route struct {
	Host    string // "" = cualquiera
	Prefix  string // "/app/" — match sobre r.URL.Path
	Backend *url.URL
	rp      *httputil.ReverseProxy
}

// CIDRs: allowlist dinámica que el control empuja en el pull.
// Swap atómico; Contains es lock-free desde el request path.
type CIDRs struct {
	v atomic.Value // []*net.IPNet
}

func (c *CIDRs) Set(nets []*net.IPNet) { c.v.Store(nets) }

// List devuelve la lista vigente (puede ser nil).
func (c *CIDRs) List() []*net.IPNet {
	if c == nil {
		return nil
	}
	if n, ok := c.v.Load().([]*net.IPNet); ok {
		return n
	}
	return nil
}

// Edge es el servidor data-plane completo.
type Edge struct {
	backend    *url.URL
	rp         *httputil.ReverseProxy // proxy del backend default
	routes     []Route                // ordenadas longest-prefix primero
	rl         *ratelimit.Limiter
	routeRL    *ratelimit.RouteLimiter
	sent       *sentinel.Sentinel
	wafe       *waf.Engine
	geo        *geoip.Resolver
	asn        *iptoasn.DB
	feeds      *feed.Feeds
	rules      *rules.Holder
	report     func(telemetry.Event)
	audit      *telemetry.Logger
	secret     string
	maxBody    int64
	tarpitS    float64
	allowed    map[string]bool
	allowCIDR  []*net.IPNet
	dynAllow   *CIDRs
	vhosts     *Vhosts  // dominios→origins empujados por control
	honeypots  []string // prefijos lowercased
	mz         *maze    // laberinto anti-crawler; nil = off
	mazeRobots bool     // servir /robots.txt trampa
	metrics    *Metrics
	jsOn       bool
	chalSecret []byte
	chalDiff   int
	// detectores v1.4 (ver detect.go)
	canaries   *Canaries // paths canario del control; nil/vacío = off
	enumWin    *ipWindow // contador 404 upstream por IP
	enumBurst  int       // 0 = feature off
	enumWindow time.Duration
	authWin    *ipWindow // contador POST fallido a auth por IP
	authBurst  int       // 0 = feature off
	authWindow time.Duration
	authPaths  []string // prefijos lowercased de rutas login
	botOn      bool     // botshape scoring
	botSeen    *dedup   // una vez/300s por ip+ua
	// v1.6:
	credCanaries *CredCanaries // marcadores credenciales-trampa del control
	cache        *RespCache    // cache de estáticos GET; nil = off
	// v1.8 private surface: rutas admin/panel solo desde privateNets
	// (WireGuard/loopback). Público ve el deny uniforme — "no existe".
	privatePaths []string     // prefijos lowercased, frontera de segmento
	privateNets  []*net.IPNet // vacío = nadie pasa (fail-closed)
	// v1.7 ghost:
	ghost        bool          // deny uniforme estilo nginx ("no existe")
	ghostProfile string        // nginx | welcome | dark
	ghostJitter  time.Duration // latencia variable extra en denies
	// observe: shadow mode — enforcement se registra como hipotético
	// (event observed=true) pero el request continúa al upstream.
	observe bool
}

// Config agrupa dependencias ya construidas por cmd/proxea-edge.
type Config struct {
	Backend     *url.URL
	Routes      []Route // prefix → backend; Backend es el fallback
	Limiter     *ratelimit.Limiter
	RouteLimit  *ratelimit.RouteLimiter // nil → se crea
	Sentinel    *sentinel.Sentinel
	WAF         *waf.Engine
	Geo         *geoip.Resolver
	IPtoASN     *iptoasn.DB // geo/ASN sin MaxMind; nil = off
	Feeds       *feed.Feeds
	Rules       *rules.Holder
	DynAllow    *CIDRs                // allowlist empujada por control; nil → se crea
	Vhosts      *Vhosts               // dominios→origins del control; nil → se crea vacío
	Reporter    func(telemetry.Event) // push async al control (nil = off)
	Audit       *telemetry.Logger
	Secret      string
	MaxBodyKB   int
	AllowedMeth []string
	TarpitSecs  float64
	AllowCIDRs  []string
	Honeypots   []string // prefijos trampa, case-insensitive
	// Observe: true corre todo el pipeline sin aplicar enforcement:
	// denies/rate/tarpits/sentinel quedan registrados como hipotéticos
	// (event observed=true) y el tráfico llega al upstream. El maze y el
	// JS challenge son excepciones documentadas: quien los habilita ya
	// eligió esa interacción explícita.
	Observe bool
	// v1.9 maze anti-crawler: laberinto infinito venenoso bajo MazePrefix.
	// Los hits NO alimentan el Sentinel — el maze ES el castigo; banear
	// al crawler lo liberaría. Eventos decision="maze" en el feed.
	MazeEnabled bool
	MazePrefix  string // ej. "/articles/" — default "/maze/"
	MazeSeed    string // salt estable; "" → deriva de ChallengeSecret/Secret
	MazeDelayMS int    // delay base por página (shaping); 0 = sin delay
	MazeLinks   int    // links por página base; 0 → 16
	MazeRobots  bool   // true = el edge sirve /robots.txt con Disallow del maze
	// v1.8 private surface: rutas admin solo alcanzables desde
	// PrivateCIDRs (WireGuard/loopback); el resto ve deny uniforme.
	PrivatePaths []string
	PrivateCIDRs []string
	// JS challenge: activo solo si flag + secret resoluble.
	JSChallenge         bool
	ChallengeSecret     string   // "" → Secret
	ChallengeDifficulty int      // 0 → 4
	Metrics             *Metrics // nil → se crea
	// Detectores v1.4:
	Canaries        *Canaries // holder canary_paths del pull (nil → se crea)
	Enum404Burst    int       // burst de 404 upstream por IP; 0 = off
	Enum404WindowS  int       // ventana segundos (default 60)
	AuthPostBurst   int       // burst POST fallidos a auth; 0 = off
	AuthPostWindowS int       // ventana segundos (default 60)
	AuthPaths       []string  // prefijos de rutas de login
	Botshape        bool      // score por UA-browser sin headers-browser
	// v1.6:
	CredCanaries *CredCanaries // marcadores cred-trampa del pull (nil → se crea)
	Cache        *RespCache    // cache de estáticos; nil = feature off
	// v1.7 ghost ("el proxy que no existe"):
	Ghost         bool   // deny uniforme página nginx (off = JSON legacy)
	GhostProfile  string // nginx | welcome | dark; default nginx si Ghost
	GhostJitterMS int    // jitter ms en denies ghost; 0 = sin latencia
	// true = los 404 del upstream pasan tal cual (APIs con JSON 404 de
	// contrato). Default false: en perfil nginx se reescriben a la página
	// nginx — sin ello el body del framework fingerprintea el origin y
	// distingue "denegado" de "no existe", que es lo que ghost borra.
	GhostPassUpstream404 bool
}

func New(cfg Config) (*Edge, error) {
	if cfg.Backend == nil {
		return nil, fmt.Errorf("backend requerido (fail-closed)")
	}
	if cfg.Secret == "" {
		return nil, fmt.Errorf("secret requerido (fail-closed)")
	}
	e := &Edge{
		backend: cfg.Backend,
		rl:      cfg.Limiter,
		sent:    cfg.Sentinel,
		wafe:    cfg.WAF,
		geo:     cfg.Geo,
		asn:     cfg.IPtoASN,
		feeds:   cfg.Feeds,
		rules:   cfg.Rules,
		report:  cfg.Reporter,
		audit:   cfg.Audit,
		secret:  cfg.Secret,
		maxBody: int64(cfg.MaxBodyKB) * 1024,
		tarpitS: cfg.TarpitSecs,
		allowed: map[string]bool{},
		observe: cfg.Observe,
	}
	if cfg.Limiter == nil {
		e.rl = ratelimit.New(0, 1<<30, 0) // sin tope real: nunca estorba
	}
	if cfg.RouteLimit != nil {
		e.routeRL = cfg.RouteLimit
	} else {
		e.routeRL = ratelimit.NewRouteLimiter()
	}
	if cfg.DynAllow != nil {
		e.dynAllow = cfg.DynAllow
	} else {
		e.dynAllow = &CIDRs{}
	}
	if cfg.Vhosts != nil {
		e.vhosts = cfg.Vhosts
	} else {
		e.vhosts = &Vhosts{}
	}
	if cfg.Metrics != nil {
		e.metrics = cfg.Metrics
	} else {
		e.metrics = NewMetrics()
	}
	if cfg.Canaries != nil {
		e.canaries = cfg.Canaries
	} else {
		e.canaries = &Canaries{}
	}
	// enum404: ventana default 60s; burst 0 → ni se crea el tracker.
	e.enumWindow = time.Duration(cfg.Enum404WindowS) * time.Second
	if e.enumWindow <= 0 {
		e.enumWindow = 60 * time.Second
	}
	if cfg.Enum404Burst > 0 {
		e.enumBurst = cfg.Enum404Burst
		e.enumWin = newIPWindow()
	}
	// credstuff: misma mecánica sobre rutas auth (prefijo, lowercase).
	e.authWindow = time.Duration(cfg.AuthPostWindowS) * time.Second
	if e.authWindow <= 0 {
		e.authWindow = 60 * time.Second
	}
	for _, p := range cfg.AuthPaths {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			e.authPaths = append(e.authPaths, p)
		}
	}
	if cfg.AuthPostBurst > 0 && len(e.authPaths) > 0 {
		e.authBurst = cfg.AuthPostBurst
		e.authWin = newIPWindow()
	}
	e.botOn = cfg.Botshape
	e.botSeen = newDedup(300 * time.Second)
	if cfg.CredCanaries != nil {
		e.credCanaries = cfg.CredCanaries
	} else {
		e.credCanaries = &CredCanaries{}
	}
	e.cache = cfg.Cache
	// ghost: perfil desconocido cae a nginx (404) — el perfil "más
	// fantasma" es el default seguro, nunca uno que delate más.
	e.ghost = cfg.Ghost
	e.ghostProfile = cfg.GhostProfile
	e.ghostJitter = time.Duration(cfg.GhostJitterMS) * time.Millisecond
	// v1.9 maze: activo solo con flag. El seed default deriva del
	// secret del edge — estable entre reboots (las páginas no cambian
	// al reiniciar: parecen contenido estático, no un generador).
	if cfg.MazeEnabled {
		seed := cfg.MazeSeed
		if seed == "" {
			seed = firstNonEmpty(cfg.ChallengeSecret, cfg.Secret)
		}
		e.mz = newMaze(cfg.MazePrefix, seed, cfg.MazeDelayMS, cfg.MazeLinks)
		e.mazeRobots = cfg.MazeRobots
	}
	// convergencia upstream 404: ver Rewrite404Decide.
	rewrite404 := Rewrite404Decide(cfg.Ghost, cfg.GhostProfile, cfg.GhostPassUpstream404)
	for _, m := range cfg.AllowedMeth {
		e.allowed[strings.ToUpper(m)] = true
	}
	for _, c := range cfg.AllowCIDRs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			e.allowCIDR = append(e.allowCIDR, n)
		}
	}
	for _, h := range cfg.Honeypots {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			e.honeypots = append(e.honeypots, h)
		}
	}
	for _, p := range cfg.PrivatePaths {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			e.privatePaths = append(e.privatePaths, p)
		}
	}
	for _, c := range cfg.PrivateCIDRs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			e.privateNets = append(e.privateNets, n)
		}
	}
	// challenge solo enciende con flag + secreto (fail-open a tarpit)
	if cfg.JSChallenge {
		secret := cfg.ChallengeSecret
		if secret == "" {
			secret = cfg.Secret
		}
		if secret != "" {
			e.jsOn = true
			e.chalSecret = []byte(secret)
			e.chalDiff = cfg.ChallengeDifficulty
			if e.chalDiff <= 0 {
				e.chalDiff = 4
			}
		}
	}
	e.rp = newReverseProxy(cfg.Backend, upstreamErrWriter(cfg.Ghost), rewrite404)
	// rutas: validar backend y pre-crear su reverse proxy; ordenar por
	// prefijo más largo (empate: la de host definido gana).
	e.routes = append([]Route(nil), cfg.Routes...)
	for i := range e.routes {
		r := &e.routes[i]
		if r.Backend == nil || r.Backend.Scheme == "" {
			return nil, fmt.Errorf("ruta %q sin backend válido (fail-closed)", r.Prefix)
		}
		if r.Prefix == "" {
			r.Prefix = "/"
		}
		r.rp = newReverseProxy(r.Backend, upstreamErrWriter(cfg.Ghost), rewrite404)
	}
	sort.SliceStable(e.routes, func(i, j int) bool {
		if len(e.routes[i].Prefix) != len(e.routes[j].Prefix) {
			return len(e.routes[i].Prefix) > len(e.routes[j].Prefix)
		}
		return e.routes[i].Host != "" && e.routes[j].Host == ""
	})
	return e, nil
}

func newReverseProxy(backend *url.URL, errFn func(http.ResponseWriter, *http.Request), rewrite404 bool) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Director: func(r *http.Request) {
			r.URL.Scheme = backend.Scheme
			r.URL.Host = backend.Host
			r.Host = backend.Host
		},
		ModifyResponse: func(resp *http.Response) error {
			scrubHeaders(resp.Header)
			if rewrite404 && resp.StatusCode == http.StatusNotFound {
				convergeUpstream404(resp)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			errFn(w, r)
		},
	}
}

// Response header scrubbing: anti-fingerprint del backend. Estos headers
// delatan el stack del origin (framework, CMS, runtime) y se borran en
// TODA respuesta proxed (default, rutas y vhosts). Server se BORRA por
// completo — no se sustituye; el nginx frontal pone el suyo. Tampoco se
// añade header propio: stealth total, nada identifica al edge.
//
// Lista exacta — nombres borrados completos:
var scrubExact = []string{
	"Server",
	"X-Powered-By",
	"Via",
	"X-Runtime",
	"X-Generator",
	"X-Served-By",
	"X-Pingback",
	"X-Version",
	originAuthHeader, // X-Proxea-Origin-Auth si el origin lo rebota
}

// prefijos (lowercase) que borran cualquier header que empiece así:
var scrubPrefix = []string{
	"x-drupal-",  // X-Drupal-Cache, X-Drupal-Dynamic-Cache, …
	"x-aspnet",   // X-AspNet-Version, X-AspNetMvc-Version, …
	"x-backend-", // X-Backend-Server, X-Backend-Host, …
	"x-proxea-",  // cualquier header interno que rebote del origin
}

// scrubHeaders elimina de h los headers fingerprinting (case-insensitive
// por canonicalización de http.Header). Segura sobre headers vacíos.
func scrubHeaders(h http.Header) {
	for _, k := range scrubExact {
		h.Del(k)
	}
	for k := range h {
		lk := strings.ToLower(k)
		for _, p := range scrubPrefix {
			if strings.HasPrefix(lk, p) {
				delete(h, k)
				break
			}
		}
	}
}

// pickProxy elige el upstream del request. ORDEN EXACTO:
//  1. rutas por prefix (longest-prefix gana; host si la ruta lo fija)
//  2. vhost por Host (apex↔www equivalentes) → origin remoto
//  3. backend default
//
// Devuelve el reverse proxy + el vhost matcheado (nil si no aplica).
func (e *Edge) pickProxy(r *http.Request) (*httputil.ReverseProxy, *VhostEntry) {
	host := normalizeHost(r.Host)
	// 1. rutas con Host fijado que coinciden (host+path = lo más
	//    específico que existe)
	for i := range e.routes {
		rt := &e.routes[i]
		if rt.Host == "" || !strings.EqualFold(rt.Host, host) {
			continue
		}
		if strings.HasPrefix(r.URL.Path, rt.Prefix) {
			return rt.rp, nil
		}
	}
	// 2. vhost por Host: un dominio provisionado gana a las rutas
	//    GLOBALES — si no, el catch-all "/" eclipsa todo dominio
	//    (bug visto en prod: el vhost nunca se alcanzaba).
	if vh := e.vhosts.Match(host); vh != nil {
		return vh.rp, vh
	}
	// 3. rutas globales sin Host; 4. backend default
	for i := range e.routes {
		rt := &e.routes[i]
		if rt.Host != "" {
			continue
		}
		if strings.HasPrefix(r.URL.Path, rt.Prefix) {
			return rt.rp, nil
		}
	}
	return e.rp, nil
}

// serveUpstream resuelve el upstream y proxy-ea; si el destino fue un
// vhost, lo deja en el evento (telemetría + métrica por dominio).
// Envuelve el writer para capturar el status real servido — alimenta
// ev.Upstream y los detectores post-respuesta (enum404, credstuff).
func (e *Edge) serveUpstream(w http.ResponseWriter, r *http.Request, ev *telemetry.Event) {
	rp, vh := e.pickProxy(r)
	if vh != nil {
		ev.Vhost = vh.Domain
	}
	// edge cache v1.6: GET a extensión estática sin credenciales →
	// lookup. Hit sirve desde memoria (variante br/identity según
	// Accept-Encoding del cliente); miss proxy-ea capturando la
	// respuesta para evaluar si es cacheable.
	if e.cache != nil && e.cache.cacheEligible(r) {
		key := cacheKey(r)
		if ent := e.cache.Get(key); ent != nil {
			e.metrics.Cache("hit")
			ev.Upstream = http.StatusOK
			ent.serve(w, r)
			e.postUpstream(r, ev)
			return
		}
		e.metrics.Cache("miss")
		// borrar Accept-Encoding edge→origin: el upstream devuelve
		// identity y el edge comprime (br) por cliente al servir.
		r.Header.Del("Accept-Encoding")
		cw := newCaptureWriter(w, e.cache.maxItem)
		rp.ServeHTTP(cw, r)
		cw.finish()
		ev.Upstream = cw.statusOr200()
		if e.cache.maybeStore(key, cw) {
			e.metrics.Cache("store")
		}
		e.postUpstream(r, ev)
		return
	}
	sw := &statusWriter{ResponseWriter: w}
	rp.ServeHTTP(sw, r)
	ev.Upstream = sw.status
	if ev.Upstream == 0 {
		ev.Upstream = http.StatusOK // nada escrito = 200 implícito
	}
	e.postUpstream(r, ev)
}

func writeDeny(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	w.Write(denyBody)
}

func clientIP(r *http.Request) string {
	// X-Real-IP primero: nginx lo pone a $remote_addr post-realip y el
	// cliente no puede inyectarlo (nginx lo sobreescribe). XFF queda como
	// fallback — su primer hop sí es falsificable si el proxy lo concatena.
	if xr := r.Header.Get("X-Real-IP"); xr != "" {
		return strings.TrimSpace(xr)
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if i := strings.Index(xff, ","); i > 0 {
			return strings.TrimSpace(xff[:i])
		}
		return strings.TrimSpace(xff)
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// cidrOK aplica el gate allow_cidrs (yaml estático): si hay entradas,
// solo esas IPs entran al pipeline. NO incluye la allowlist del control —
// esa es exención (exempt), no gate: mezclarlas deja el edge denegando a
// todo el mundo en cuanto exista una entrada dinámica.
func (e *Edge) cidrOK(ip string) bool {
	if len(e.allowCIDR) == 0 {
		return true // sin allowlist → todo permitido
	}
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, n := range e.allowCIDR {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

// exempt: la allowlist dinámica (control → pull) exime del pipeline de
// seguridad completo. Uso: IP del owner/operador, uptime monitors, hooks
// internos que jamás deben tarpitear ni banearse. Sigue logueándose
// (decision allow, reason allowlist).
func (e *Edge) exempt(ip string) bool {
	dyn := e.dynAllow.List()
	if len(dyn) == 0 {
		return false
	}
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, n := range dyn {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

// honeypotHit: prefijo case-insensitive sobre el path (sin query).
func (e *Edge) honeypotHit(path string) string {
	if len(e.honeypots) == 0 {
		return ""
	}
	low := strings.ToLower(path)
	for _, h := range e.honeypots {
		if strings.HasPrefix(low, h) {
			return h
		}
	}
	return ""
}

// privateHit: como honeypotHit pero con frontera de segmento —
// "/admin" matchea "/admin" y "/admin/x" pero no "/administrator".
func (e *Edge) privateHit(path string) string {
	if len(e.privatePaths) == 0 {
		return ""
	}
	low := strings.ToLower(path)
	for _, p := range e.privatePaths {
		if low == p || strings.HasPrefix(low, p+"/") {
			return p
		}
	}
	return ""
}

// privateIP: ¿el cliente viene por red privada (WG/loopback)? Sin
// CIDRs configurados nadie pasa — fail-closed, nunca fail-open.
func (e *Edge) privateIP(ip string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, n := range e.privateNets {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

// denyOrObserve aplica o registra una negación. En enforce escribe el
// deny uniforme y devuelve true (el request terminó). En observe marca
// observed=true y devuelve false: el pipeline sigue hasta el upstream.
// Solo la PRIMERA acción hipotética fija Decision/Reason — es la que
// enforcement real habría ejecutado antes de cortar el pipeline; las
// capas posteriores siguen corriendo para scoring/detección, pero no
// pisan ese veredicto.
func (e *Edge) denyOrObserve(w http.ResponseWriter, r *http.Request, ev *telemetry.Event, reason string) bool {
	if e.observe {
		if !ev.Observed {
			ev.Decision, ev.Reason = "deny", reason
			ev.Observed = true
		}
		return false
	}
	ev.Decision, ev.Reason = "deny", reason
	e.deny(w, r)
	return true
}

// tarpitOrObserve: igual que denyOrObserve para una acción tarpit.
// Un tarpit observado no puede "simularse" sin frenar al cliente —
// la única observación honesta es dejar pasar el request al upstream.
func (e *Edge) tarpitOrObserve(w http.ResponseWriter, ev *telemetry.Event, reason string) bool {
	if e.observe {
		if !ev.Observed {
			ev.Decision, ev.Reason = "tarpit", reason
			ev.Observed = true
		}
		return false
	}
	ev.Decision, ev.Reason = "tarpit", reason
	e.serveTarpit(w)
	return true
}

// ServeHTTP es el pipeline completo.
func (e *Edge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// anti-spoof: el secreto edge→origin jamás lo fija el cliente,
	// ni siquiera en requests que terminen en deny o en el backend default.
	r.Header.Del(originAuthHeader)
	start := time.Now()
	ip := clientIP(r)
	// metering v1.6: countWriter cuenta TODOS los bytes servidos al
	// cliente (upstream, cache y denies pasan por él); countReader
	// cuenta el cuerpo realmente leído. El dominio del metering es el
	// Host normalizado — así también cuentan requests denegados.
	mw := &countWriter{ResponseWriter: w}
	w = mw
	var inMeter *countReader
	if r.Body != nil {
		inMeter = &countReader{rc: r.Body}
		r.Body = inMeter
	}
	ev := telemetry.Event{TS: start, IP: ip, Method: r.Method, Path: r.URL.RequestURI(), UA: r.UserAgent()}
	if sk := sentinel.ScoreKey(ip); sk != ip {
		ev.ScoreKey = sk
	}
	defer func() {
		ev.Latency = float64(time.Since(start).Microseconds()) / 1000.0
		e.metrics.Observe(ev.Decision, ev.Vhost, ev.Latency)
		var inB int64
		if inMeter != nil {
			inB = inMeter.n
		}
		e.metrics.Meter(normalizeHost(r.Host), inB, mw.n)
		if e.audit != nil {
			e.audit.Write(ev)
		}
		if e.report != nil {
			e.report(ev)
		}
	}()

	// -1. endpoint interno del JS challenge: antes de TODO
	// (un IP en tarpit/ban debe poder resolver el reto).
	if e.jsOn && r.URL.Path == challengePath {
		e.serveChallengeVerify(w, r, ip)
		ev.Decision, ev.Reason = "challenge", "verify"
		return
	}

	// -0.5 allowlist del control (exención): salta TODO el pipeline de
	// seguridad — method/honeypot/WAF/reglas/Sentinel — y va directo al
	// upstream. El request queda auditado igual.
	if e.exempt(ip) {
		ev.Decision, ev.Reason = "allow", "allowlist"
		e.serveUpstream(w, r, &ev)
		return
	}

	// 0. preflight: CIDR allowlist + método + tamaño
	if !e.cidrOK(ip) {
		if e.denyOrObserve(w, r, &ev, "cidr") {
			return
		}
	}
	if !e.allowed[r.Method] {
		if e.denyOrObserve(w, r, &ev, "method") {
			return
		}
	}
	if r.ContentLength > e.maxBody {
		if e.denyOrObserve(w, r, &ev, "body_size") {
			return
		}
	}
	// El cap de body ES parte del enforcement de body_size: en observe
	// no se instala — un body grande también debe llegar intacto al
	// upstream (la decisión hipotética ya quedó en el evento).
	if !e.observe {
		r.Body = http.MaxBytesReader(w, r.Body, e.maxBody)
	}

	// 0.5 honeypot: paths trampa que el tráfico legítimo jamás toca.
	// Antes del WAF — ni gastar análisis: deny + score directo.
	if h := e.honeypotHit(r.URL.Path); h != "" {
		e.sent.RecordEvent(ip, "signature")
		ev.FastHit = "honeypot"
		if e.denyOrObserve(w, r, &ev, "honeypot:"+strings.TrimPrefix(h, "/")) {
			return
		}
	}

	// 0.55 private surface (v1.8): rutas admin/panel solo desde
	// privateNets (WireGuard). Un probe público recibe el mismo deny
	// uniforme que cualquier path inexistente — el panel "no existe"
	// en internet. Score de firma: quien escanea /admin se marca.
	if p := e.privateHit(r.URL.Path); p != "" && !e.privateIP(ip) {
		e.sent.RecordEvent(ip, "signature")
		if ev.FastHit == "" {
			ev.FastHit = "private"
		}
		if e.denyOrObserve(w, r, &ev, "private:"+strings.TrimPrefix(p, "/")) {
			return
		}
	}

	// 0.6 canary tokens: paths trampa del control (pull). Tocarlos es
	// certeza de scanner → score máximo (ban en el acto) + deny seco.
	// Jamás se sirve contenido real: la trampa no debe delatar ni
	// confirmar que existe.
	if c := e.canaries.Match(r.URL.Path); c != "" {
		e.sent.RecordEvent(ip, "canary")
		e.metrics.Detect("canary")
		if ev.FastHit == "" {
			ev.FastHit = "canary"
		}
		p := r.URL.Path
		if len(p) > 48 {
			p = p[:48]
		}
		if e.denyOrObserve(w, r, &ev, "canary:"+strings.TrimPrefix(p, "/")) {
			return
		}
	}

	// 0.65 credential canary (v1.6): POST a una auth_path cuyo body
	// contiene un marcador del control = credencial filtrada siendo
	// probada (credential stuffing con listas que llevan el cebo).
	// Mismo efecto que tocar un canary path: score máximo + deny.
	// El body se repone íntegro si no hay hit — la request sigue.
	if r.Method == http.MethodPost && len(e.authPaths) > 0 &&
		e.authPathHit(r.URL.Path) && len(e.credCanaries.List()) > 0 {
		if marker, hit := e.sniffCredCanary(r); hit {
			e.sent.RecordEvent(ip, "canary")
			e.metrics.Detect("credcanary")
			if ev.FastHit == "" {
				ev.FastHit = "credcanary"
			}
			if e.denyOrObserve(w, r, &ev, "credcanary:"+marker) {
				return
			}
		}
	}

	// 0.7 botshape: UA de browser sin headers de browser (una vez por
	// ip+ua cada 300s — no inflar el score repitiendo la señal).
	if e.botOn && botShapeSuspect(r) &&
		e.botSeen.mark(sentinel.ScoreKey(ip)+" "+r.UserAgent(), start) {
		e.sent.RecordEvent(ip, "botshape")
		e.metrics.Detect("botshape")
	}

	// 0.8 maze anti-crawler (v1.9): paths bajo el prefijo sirven el
	// laberinto infinito — antes del WAF (no gastar análisis en ellos).
	// No hay deny ni score: el maze ES el castigo, y cualquier crawler
	// que lo siga se delata solo en el feed (decision="maze").
	// Si observe ya convirtió un enforcement anterior, el maze no se aplica:
	// enforcement real jamás habría llegado a esta capa. Cuando sí se
	// alcanza limpio, el maze queda unchanged — es contenido-trampa opt-in,
	// no una negación de tráfico legítimo.
	if e.mz != nil && !ev.Observed {
		if e.mazeRobots && (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
			r.URL.Path == "/robots.txt" {
			ev.Decision, ev.Reason = "maze", "robots"
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(e.mz.robotsTXT())
			return
		}
		if e.mz.hit(r.URL.Path) {
			ev.Decision, ev.Reason = "maze", "maze"
			e.mz.serve(w, r.URL.Path)
			return
		}
	}

	// 1. WAF: firmas rápidas + Coraza (según modo)
	wres := e.wafe.Inspect(r, w)
	// Un FastHit previo (honeypot/private/canary observado) es la primera
	// señal del pipeline y no se pisa; sin él, el WAF marca la suya.
	if ev.FastHit == "" {
		ev.FastHit = wres.FastHit
	}
	// reglas CRS matcheadas: en detection permite ver qué HABRÍA
	// bloqueado el WAF (observabilidad del modo shadow).
	if len(wres.Matched) > 0 {
		const max = 8
		if len(wres.Matched) > max {
			ev.WAFRules = wres.Matched[:max]
		} else {
			ev.WAFRules = wres.Matched
		}
	}
	if wres.Blocked {
		e.sent.RecordEvent(ip, "signature")
		var reason string
		if wres.PatchHit {
			// patch engine del control: bloquea aunque el WAF principal
			// esté en detection_only. Reason con id de regla si se ve.
			e.metrics.Detect("patchblock")
			if wres.PatchID != 0 {
				reason = fmt.Sprintf("waf:patch:%d", wres.PatchID)
			} else {
				reason = "waf:patch"
			}
		} else {
			reason = "waf:" + firstNonEmpty(wres.FastHit, "coraza")
		}
		if e.denyOrObserve(w, r, &ev, reason) {
			return
		}
	}

	// 2. rate limit por IP
	if !e.rl.Allow(ip) {
		e.sent.RecordEvent(ip, "rate")
		// Retry-After es parte del enforcement: en un pass-through
		// observado sería una señal/header falso sobre la respuesta real.
		if !e.observe {
			w.Header().Set("Retry-After", "10")
		}
		if e.denyOrObserve(w, r, &ev, "rate") {
			return
		}
	}

	// 3. feeds blocklist → alimenta score
	sig := wres.FastHit != "" || wres.CorazaHit
	if e.feeds != nil {
		if f := e.feeds.Listed(ip); f != "" {
			e.sent.RecordEvent(ip, "signature")
			sig = true
			// La razón de un feed no reemplaza un enforcement hipotético
			// anterior: ese veredicto es el que enforcement real habría
			// aplicado antes de llegar a esta capa.
			if !ev.Observed {
				ev.Reason = "feed:" + f
			}
		}
	}

	// geo enriquecimiento: mmdb primero; si no resuelve, iptoasn TSV.
	if e.geo != nil {
		ev.Country, ev.ASN, _ = e.geo.Lookup(ip)
	}
	if ev.Country == "" && ev.ASN == "" && e.asn != nil {
		if org, cc, ok := e.asn.Lookup(ip); ok {
			ev.ASN, ev.Country = org, cc
		}
	}

	// 3.5 reglas del control (pusheadas por tenant)
	if e.rules != nil {
		if v := e.rules.Get().Eval(rules.ReqCtx{
			URI:     r.URL.RequestURI(),
			Method:  r.Method,
			UA:      r.UserAgent(),
			Country: ev.Country,
			ASN:     ev.ASN,
			IP:      ip,
		}); v.Matched {
			switch v.Action {
			case "allow":
				// Un allow explícito sigue cortando el pipeline como
				// siempre; si ya había enforcement hipotético anterior,
				// ese veredicto es el que enforcement real habría
				// ejecutado antes de llegar aquí y no se pisa.
				if !ev.Observed {
					ev.Decision, ev.Reason = "allow",
						fmt.Sprintf("rule:%d", v.RuleID)
				}
				e.serveUpstream(w, r, &ev)
				return
			case "deny":
				if e.denyOrObserve(w, r, &ev, fmt.Sprintf("rule:%d", v.RuleID)) {
					return
				}
			case "tarpit":
				if e.tarpitOrObserve(w, &ev, fmt.Sprintf("rule:%d", v.RuleID)) {
					return
				}
			case "rate":
				// rate:N/min por (regla, IP). Pasar no permite:
				// la request sigue el pipeline normal.
				key := fmt.Sprintf("%d|%s", v.RuleID, ip)
				if !e.routeRL.Allow(key, v.RatePerMin) {
					e.sent.RecordEvent(ip, "rate")
					if !e.observe {
						w.Header().Set("Retry-After", "10")
					}
					if e.denyOrObserve(w, r, &ev, "route_rate") {
						return
					}
				}
			case "score":
				e.sent.AddScore(ip, v.Score)
				if ev.Reason == "" {
					ev.Reason = fmt.Sprintf("rule:%d", v.RuleID)
				}
			}
		}
	}

	// 3.8 cookie challenge: antes de Sentinel. Una px_ch válida baja
	// el score a la mitad (demostró ejecutar JS → probablemente humano).
	cookieOK := e.jsOn && e.validChallengeCookie(r, ip)
	if cookieOK {
		if ev.FastHit == "" {
			ev.FastHit = "challenge_ok"
		}
		e.sent.HalveScore(ip)
	}

	// 4. Sentinel scoring
	v := e.sent.Analyze(sentinel.ReqCtx{
		IP:           ip,
		Method:       r.Method,
		Path:         r.URL.RequestURI(),
		UserAgent:    r.UserAgent(),
		AuthOK:       false, // edge público: sin auth gate por ahora
		SignatureHit: sig,
	})
	ev.Score = v.Score
	switch v.Action {
	case sentinel.ActionTarpit:
		// tarpit por score (no ban): JS challenge en vez de tarpit si
		// está activo y el cliente aún no resolvió. El challenge es una
		// excepción deliberada del observe mode cuando es la PRIMERA acción:
		// es opt-in y sigue siendo enforcement real si el operador lo habilita.
		if e.jsOn && !cookieOK && !ev.Observed && strings.HasPrefix(v.Reason, "tarpit:") {
			ev.Decision = "challenge"
			if ev.Reason == "" {
				ev.Reason = v.Reason
			}
			e.serveChallengePage(w, r, ip)
			return
		}
		reason := ev.Reason
		if reason == "" {
			reason = v.Reason
		}
		if e.tarpitOrObserve(w, &ev, reason) {
			return
		}
	case sentinel.ActionDeny:
		reason := ev.Reason
		if reason == "" {
			reason = v.Reason
		}
		if e.denyOrObserve(w, r, &ev, reason) {
			return
		}
	}

	// 5. allow → rutas prefix → vhost por Host → backend default
	// Si observe ya convirtió una acción anterior, Decision/Reason quedan
	// con el enforcement hipotético; el upstream igual se sirve aquí.
	if !ev.Observed {
		ev.Decision = "allow"
		if ev.Reason == "" {
			ev.Reason = v.Reason
		}
	}
	e.serveUpstream(w, r, &ev)
}

// Metrics expone el acumulador (heartbeat rps_1m, tests).
func (e *Edge) Metrics() *Metrics { return e.metrics }

// StatusHandler expone métricas del edge (admin local).
func (e *Edge) StatusHandler(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{
		"status":   "ok",
		"sentinel": e.sent.Status(),
		"global": map[string]any{
			"ddos_mode": e.rl.DDoSMode(),
			"rps":       e.rl.GlobalRPS(),
		},
		"backend":   e.backend.String(),
		"vhosts":    e.vhosts.Health(), // [{domain,origin,up,latency_ms,fails}]
		"geo":       e.geo != nil && e.geo.Loaded(),
		"iptoasn":   e.asn != nil && e.asn.Len() > 0,
		"challenge": e.jsOn,
		"uptime_s":  int64(e.metrics.Uptime()),
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

// MetricsHandler sirve /_proxea/metrics en texto Prometheus.
func (e *Edge) MetricsHandler(w http.ResponseWriter, r *http.Request) {
	g := Gauges{
		BannedIPs: e.sent.BannedCount(),
		OriginUp:  e.vhosts.UpMap(),
	}
	if e.rules != nil {
		g.RulesActive = e.rules.Len()
	}
	if e.feeds != nil {
		g.FeedEntries = e.feeds.Stats()
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	e.metrics.WriteProm(w, g)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
