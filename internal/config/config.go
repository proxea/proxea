// Package config carga y recarga en caliente la configuración del edge.
// Si el archivo nuevo es inválido, conserva la config previa (fail-safe).
package config

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// Config es la configuración completa de proxea-edge.
type Config struct {
	Mode string `yaml:"mode"` // "edge" | "agent"
	// Observe: modo observación (shadow). Todo el pipeline corre y los
	// eventos registran lo que enforcement HABRÍA hecho, pero ninguna
	// acción bloquea, frena o instala bans reales. Default false = enforce.
	Observe bool `yaml:"observe"`

	Listen      string `yaml:"listen"`       // "127.0.0.1:8091"
	AdminListen string `yaml:"admin_listen"` // "127.0.0.1:8092"
	Backend     string `yaml:"backend"`      // "http://127.0.0.1:8080"

	// Rutas host→backend para multi-sitio futuro; si vacío se usa Backend.
	Routes []Route `yaml:"routes"`

	Thresholds Thresholds `yaml:"thresholds"`
	Rate       RateConf   `yaml:"rate"`
	Tarpit     TarpitConf `yaml:"tarpit"`

	ControlURL   string `yaml:"control_url"`   // "http://127.0.0.1:8090"
	ControlToken string `yaml:"control_token"` // edge_token del tenant
	TenantID     string `yaml:"tenant_id"`
	// Intervalo del pull de reglas desde control (segundos; default 60).
	ControlPullSeconds int `yaml:"control_pull_seconds"`

	GeoDBPath   string            `yaml:"geo_db"`       // GeoLite2 .mmdb (country+ASN)
	NftSet      string            `yaml:"nft_set"`      // set nftables para bans L4, ej. "proxea_ban"
	AuditPath   string            `yaml:"audit_log"`    // jsonl local
	ConfigCache string            `yaml:"config_cache"` // último config bueno recibido de control
	FeedURLs    map[string]string `yaml:"feed_urls"`    // nombre → URL blocklist

	AllowedMeth []string `yaml:"allowed_methods"` // default GET,POST,HEAD
	AllowCIDRs  []string `yaml:"allow_cidrs"`     // allowlist L7 opcional
	EdgeSecret  string   `yaml:"edge_secret"`     // HMAC edge (auth requests internos)
	NftDryRun   bool     `yaml:"nft_dry_run"`     // stub firewall

	AdminToken string `yaml:"admin_token"` // para /_proxea/* admin API

	// Honeypot: prefijos trampa (case-insensitive). Quien los toca es
	// bot: deny directo + score. Vacío = off.
	HoneypotPaths []string `yaml:"honeypot_paths"`

	// Maze anti-crawler (v1.9): laberinto infinito de páginas basura
	// deterministas bajo maze_prefix. El crawler que entra no sale y
	// encima ingiere veneno para su dataset. Los hits no alimentan el
	// Sentinel — el maze ES el castigo (banear liberaría al crawler).
	MazeEnabled bool   `yaml:"maze_enabled"`
	MazePrefix  string `yaml:"maze_prefix"`   // ej. "/articles/"; default "/maze/"
	MazeSeed    string `yaml:"maze_seed"`     // salt estable; vacío → deriva de edge_secret
	MazeDelayMS int    `yaml:"maze_delay_ms"` // delay base ms por página; 0 = sin delay
	MazeLinks   int    `yaml:"maze_links"`    // links/página base; 0 → 16
	MazeRobots  bool   `yaml:"maze_robots"`   // servir /robots.txt con Disallow del maze

	// Private surface (v1.8): rutas admin/panel alcanzables SOLO desde
	// private_cidrs (WireGuard/loopback). Un probe público recibe el
	// deny uniforme — el path "no existe" en internet. Frontera de
	// segmento: "/admin" cubre "/admin/x" pero no "/administrator".
	PrivatePaths []string `yaml:"private_paths"`
	PrivateCIDRs []string `yaml:"private_cidrs"`

	// ASN/geo sin MaxMind: TSV de iptoasn.com (gzip) con cache en disco.
	ASNFeedURL string `yaml:"asn_feed_url"` // ej. https://iptoasn.com/data/ip2asn-combined.tsv.gz
	ASNCache   string `yaml:"asn_cache"`    // path local del TSV cacheado

	// JS challenge anti-bot (PoW sha256) cuando sentinel manda tarpit
	// por score. Secret dedicado opcional; vacío → edge_secret.
	JSChallenge         bool   `yaml:"js_challenge"`
	ChallengeSecret     string `yaml:"challenge_secret"`
	ChallengeDifficulty int    `yaml:"challenge_difficulty"` // ceros hex, default 4

	// Enroll: si no hay control_token pero sí enroll_token, el edge
	// se autoregistra al boot (POST /v1/edges/enroll) y cachea el token.
	EnrollToken string `yaml:"enroll_token"`

	// OriginInsecure: SOLO para origins https de vhosts con cert
	// self-signed (labs). Default false = verificar TLS normal;
	// un origin con cert inválido falla visible, nunca silencioso.
	OriginInsecure bool `yaml:"origin_insecure"`

	// OriginAllowPrivate: opt-out del SSRF guard. Default false =
	// los origins de vhosts DEBEN resolver a IP pública (loopback,
	// privados, link-local, metadata, CGNAT rechazados al compilar
	// y en cada dial). true solo para labs/integración interna.
	OriginAllowPrivate bool `yaml:"origin_allow_private"`

	// Detección de enumeración: burst de respuestas upstream 404 por IP.
	// enum_404_burst es *int para distinguir "ausente" (→ default 20) de
	// "0 explícito" (→ feature OFF). Ventana deslizante en segundos.
	Enum404Burst   *int `yaml:"enum_404_burst"`    // default 20; 0 = off
	Enum404WindowS int  `yaml:"enum_404_window_s"` // default 60

	// Credential stuffing: burst de POSTs fallidos a rutas auth por IP.
	// Mismo esquema *int: ausente → 15, 0 explícito → off. Un status
	// 2xx-3xx del upstream (login OK) resetea el contador de la IP.
	AuthPostBurst   *int     `yaml:"auth_post_burst"`    // default 15; 0 = off
	AuthPostWindowS int      `yaml:"auth_post_window_s"` // default 60
	AuthPaths       []string `yaml:"auth_paths"`         // prefijos de rutas de login

	// Botshape: UA de browser SIN headers de browser (Accept-Language,
	// Accept-Encoding, sec-fetch-*) → score medio. *bool: ausente → on.
	Botshape *bool `yaml:"botshape"` // default true

	// Bans L4 reales en nftables (opt-in, default false — separado del
	// fw.Nft legacy de nft_set/nft_dry_run). Failsafe duro: allowlist
	// dinámica, allow_cidrs, loopback e IPs propias jamás se bannean.
	NftBans     bool   `yaml:"nft_bans"`
	NftBanTable string `yaml:"nft_ban_table"` // default "inet proxea-fw"
	NftBanSet   string `yaml:"nft_ban_set"`   // default "banned4" (ipv4_addr)
	NftBanSet6  string `yaml:"nft_ban_set6"`  // default "banned6" (ipv6_addr)

	// WAF Coraza + OWASP CRS (coreruleset v4 embebido).
	// waf_crs: true carga el set completo con directivas default
	// (body-access/JSON inline + @crs-setup.conf.example + @owasp_crs/*.conf +
	// SecRuleEngine según el modo efectivo). waf_directives es el
	// override crudo de seclang — si viene, gana sobre el default
	// (puede usar los mismos Includes @…, resueltos del FS embebido;
	// rutas del OS no resuelven). Ambos vacíos/false → Coraza off y
	// solo corren las firmas rápidas (comportamiento histórico).
	// El control puede además empujar waf_directives en el pull
	// (virtual patching): se concatenan DESPUÉS de las del yaml.
	WAFCRS        bool   `yaml:"waf_crs"`
	WAFDirectives string `yaml:"waf_directives"`
	// waf_blocking: Coraza CORTA requests que disparen reglas. El
	// default seguro es solo detectar: blocking exige opt-in explícito
	// (este flag o thresholds.detection_only: false). El edge sirve
	// tráfico real — un false positive en blocking tira la API en produccion.
	WAFBlocking bool `yaml:"waf_blocking"`

	// Edge cache de estáticos (v1.6): GET a rutas con extensión
	// estática (.css/.js/.png/…), sin Authorization/Cookie ni
	// no-cache propio → LRU en memoria acotado por bytes, TTL del
	// origin (Cache-Control max-age, clamp a max_ttl) o default_ttl
	// si el origin no declara. Sirve variante brotli o identity según
	// el Accept-Encoding del cliente. Opt-in (default off).
	CacheEnabled   bool `yaml:"cache_enabled"`       // default false
	CacheMaxMB     int  `yaml:"cache_max_mb"`        // default 64
	CacheMaxItemKB int  `yaml:"cache_max_item_kb"`   // default 2048
	CacheDefTTLS   int  `yaml:"cache_default_ttl_s"` // default 300
	CacheMaxTTLS   int  `yaml:"cache_max_ttl_s"`     // default 86400

	// Ghost mode (v1.7): "el proxy que no existe". Toda negación del
	// pipeline devuelve la página 404 bit-exacta de un nginx pelado
	// (o welcome 200 / socket cerrado) en vez del JSON denied — el
	// investigador no distingue el edge de un nginx sin site y no
	// aprende ni que hay un proxy. Off = deny JSON legacy.
	GhostMode     bool   `yaml:"ghost_mode"`      // default false
	GhostProfile  string `yaml:"ghost_profile"`   // nginx|welcome|dark; default nginx
	GhostJitterMS int    `yaml:"ghost_jitter_ms"` // latencia extra 0..N en denies; default 0
	// Convergencia upstream 404: en ghost+nginx los 404 DEL BACKEND se
	// reescriben a la página nginx — si no, el body del framework
	// (FastAPI JSON, etc.) fingerprintea el origin y distingue deny de
	// no-existe, que es exactamente lo que ghost existe para borrar.
	// Default false = reescribir (estricto). true = pasar los 404 del
	// upstream tal cual — para apps cuya API usa JSON 404 como contrato.
	GhostPassUpstream404 bool `yaml:"ghost_pass_upstream_404"`

	// ACME: TLS on-demand para los dominios de los vhosts vigentes.
	ACME ACMEConf `yaml:"acme"`
}

// wafCRSDefault usa el @coraza.conf-recommended real — desde coraza
// v3.8.1 el parser conoce SecRequestBodyJsonDepthLimit y el include
// completo parsea limpio (con v3.3.3 había que replicar a mano un
// subconjunto porque un solo directive desconocido tumbaba todo el
// parseo). El recommended suma hardening que la réplica no tenía:
// validación estricta de multipart (evasiones), límite de argumentos
// anti-bypass por flooding, rechazo de bodies que no parsean y cap
// de profundidad JSON (anti-bomba de recursión). El pipeline del edge
// no procesa fases de response, así que las directivas de response
// body del recommended quedan inertes (cero costo) hasta que se cableen.
// El SecRuleEngine se apéndice al final según el modo efectivo y gana
// sobre el DetectionOnly inicial del recommended.
const wafCRSDefault = `Include @coraza.conf-recommended
Include @crs-setup.conf.example
Include @owasp_crs/*.conf
`

// WAFBlockingMode resuelve si Coraza opera en blocking:
// waf_blocking: true siempre bloquea (flag explícita, gana a todo);
// si no, detection_only: false (histórico) también implica blocking.
// Con el yaml del ejemplo (detection_only: true) queda en detection.
func (c *Config) WAFBlockingMode() bool {
	return c.WAFBlocking || !c.Thresholds.DetectionOnly
}

// EffectiveWAFDirectives devuelve las directivas seclang efectivas:
// waf_directives verbatim si vino (el operador controla SecRuleEngine
// ahí); si no, el default CRS cuando waf_crs: true con el engine según
// el modo; "" si ninguno aplica → solo firmas rápidas (status quo).
func (c *Config) EffectiveWAFDirectives() string {
	if d := strings.TrimSpace(c.WAFDirectives); d != "" {
		return d
	}
	if !c.WAFCRS {
		return ""
	}
	engine := "DetectionOnly"
	if c.WAFBlockingMode() {
		engine = "On"
	}
	return wafCRSDefault + "SecRuleEngine " + engine
}

// Enum404BurstVal resuelve el burst de 404: ausente → 20, explícito
// (incluido 0) → el valor. 0 desactiva la detección de enumeración.
func (c *Config) Enum404BurstVal() int {
	if c.Enum404Burst == nil {
		return 20
	}
	return *c.Enum404Burst
}

// AuthPostBurstVal resuelve el burst de POSTs a auth: ausente → 15,
// 0 explícito → feature off.
func (c *Config) AuthPostBurstVal() int {
	if c.AuthPostBurst == nil {
		return 15
	}
	return *c.AuthPostBurst
}

// BotshapeEnabled: botshape on salvo `botshape: false` explícito.
func (c *Config) BotshapeEnabled() bool {
	return c.Botshape == nil || *c.Botshape
}

// ACMEConf configura autocert (Let's Encrypt) para los dominios que
// el control empuja en vhosts. Disabled por defecto.
type ACMEConf struct {
	Enabled    bool   `yaml:"enabled"`
	Email      string `yaml:"email"`       // contacto Let's Encrypt
	CacheDir   string `yaml:"cache_dir"`   // certs + account key
	ListenTLS  string `yaml:"listen_tls"`  // ":443"
	ListenHTTP string `yaml:"listen_http"` // ":80" (challenge + redirect)
}

// Route mapea host/path-prefix → backend.
type Route struct {
	Host    string `yaml:"host"`    // "" = cualquiera
	Prefix  string `yaml:"prefix"`  // "/app/" default "/"
	Backend string `yaml:"backend"` // "http://127.0.0.1:8080"
}

// Thresholds del Sentinel.
type Thresholds struct {
	TarpitScore   float64 `yaml:"tarpit_score"`   // 65
	BanScore      float64 `yaml:"ban_score"`      // 85
	BanSeconds    int     `yaml:"ban_seconds"`    // 3600
	GlobalRPS     int     `yaml:"global_rps"`     // 400 → ddos_mode
	Decay         float64 `yaml:"score_decay"`    // 0.92
	DetectionOnly bool    `yaml:"detection_only"` // WAF loggea sin bloquear
}

// RateConf token bucket.
type RateConf struct {
	PerMin  int   `yaml:"per_min"`  // 120
	Burst   int   `yaml:"burst"`    // 30
	MaxBody int64 `yaml:"max_body"` // 65536
}

// TarpitConf mitigación lenta.
type TarpitConf struct {
	Seconds float64 `yaml:"seconds"` // 8
}

// Defaults aplica los valores del prototipo cuando el YAML no los trae.
func (c *Config) Defaults() {
	if c.Mode == "" {
		c.Mode = "edge"
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8091"
	}
	if c.AdminListen == "" {
		c.AdminListen = "127.0.0.1:8092"
	}
	if c.Thresholds.TarpitScore == 0 {
		c.Thresholds.TarpitScore = 65
	}
	if c.Thresholds.BanScore == 0 {
		c.Thresholds.BanScore = 85
	}
	if c.Thresholds.BanSeconds == 0 {
		c.Thresholds.BanSeconds = 3600
	}
	if c.Thresholds.GlobalRPS == 0 {
		c.Thresholds.GlobalRPS = 400
	}
	if c.Thresholds.Decay == 0 {
		c.Thresholds.Decay = 0.92
	}
	if c.Rate.PerMin == 0 {
		c.Rate.PerMin = 120
	}
	if c.Rate.Burst == 0 {
		c.Rate.Burst = 30
	}
	if c.Rate.MaxBody == 0 {
		c.Rate.MaxBody = 65536
	}
	if c.Tarpit.Seconds == 0 {
		c.Tarpit.Seconds = 8
	}
	if c.ControlPullSeconds == 0 {
		c.ControlPullSeconds = 60
	}
	if c.NftSet == "" {
		c.NftSet = "proxea_ban"
	}
	if c.Enum404WindowS == 0 {
		c.Enum404WindowS = 60
	}
	if c.AuthPostWindowS == 0 {
		c.AuthPostWindowS = 60
	}
	if len(c.AuthPaths) == 0 {
		c.AuthPaths = []string{"/auth", "/login", "/signin", "/api/auth"}
	}
	if c.NftBanTable == "" {
		c.NftBanTable = "inet proxea-fw"
	}
	if c.NftBanSet == "" {
		c.NftBanSet = "banned4"
	}
	if c.NftBanSet6 == "" {
		c.NftBanSet6 = "banned6"
	}
	if len(c.AllowedMeth) == 0 {
		c.AllowedMeth = []string{"GET", "POST", "HEAD"}
	}
	if c.ChallengeDifficulty == 0 {
		c.ChallengeDifficulty = 4
	}
	if c.CacheEnabled {
		if c.CacheMaxMB == 0 {
			c.CacheMaxMB = 64
		}
		if c.CacheMaxItemKB == 0 {
			c.CacheMaxItemKB = 2048
		}
		if c.CacheDefTTLS == 0 {
			c.CacheDefTTLS = 300
		}
		if c.CacheMaxTTLS == 0 {
			c.CacheMaxTTLS = 86400
		}
	}
	if c.ACME.Enabled {
		if c.ACME.ListenTLS == "" {
			c.ACME.ListenTLS = ":443"
		}
		if c.ACME.ListenHTTP == "" {
			c.ACME.ListenHTTP = ":80"
		}
		if c.ACME.CacheDir == "" {
			c.ACME.CacheDir = "acme-cache"
		}
	}
}

// Load lee y valida un archivo YAML de configuración.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config read: %w", err)
	}
	var c Config
	// Decoder estricto: un campo desconocido (casi siempre un typo, p.ej.
	// `ghost_mod` en vez de `ghost_mode`) es un error de arranque, no una
	// configuraci�n silenciosamente distinta de la que el operador escribi�.
	// Fail-closed tambi�n aplica a leer la propia configuraci�n.
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config parse: %w", err)
	}
	c.Defaults()
	if c.Mode != "edge" && c.Mode != "agent" {
		return nil, fmt.Errorf("mode inválido: %q", c.Mode)
	}
	return &c, nil
}

// Manager mantiene la config viva y soporta reload en caliente.
// Si el reload falla, conserva la config anterior.
type Manager struct {
	mu  sync.RWMutex
	cfg *Config
}

func NewManager(initial *Config) *Manager {
	return &Manager{cfg: initial}
}

// Get devuelve la config actual (código no la muta).
func (m *Manager) Get() *Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

// Reload recarga desde path; devuelve la config vieja y error si falló
// (la config vigente no cambia en ese caso).
func (m *Manager) Reload(path string) error {
	next, err := Load(path)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.cfg = next
	m.mu.Unlock()
	return nil
}

// Apply sustituye la config (push desde control), persistiendo en cachePath.
func (m *Manager) Apply(c *Config, cachePath string) error {
	c.Defaults()
	m.mu.Lock()
	m.cfg = c
	m.mu.Unlock()
	if cachePath != "" {
		raw, err := yaml.Marshal(c)
		if err != nil {
			return err
		}
		return os.WriteFile(cachePath, raw, 0o600)
	}
	return nil
}
