// proxea-edge: data-plane de PROXEA.
// Un solo binario: mode=edge (proxy+WAF+sentinel+tarpit+fw)
// o mode=agent (solo telemetría + firewall, sin proxy).
package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/proxea/proxea/internal/config"
	"github.com/proxea/proxea/internal/control"
	"github.com/proxea/proxea/internal/feed"
	"github.com/proxea/proxea/internal/firewall"
	"github.com/proxea/proxea/internal/geoip"
	"github.com/proxea/proxea/internal/iptoasn"
	"github.com/proxea/proxea/internal/nginxshim"
	"github.com/proxea/proxea/internal/proxy"
	"github.com/proxea/proxea/internal/ratelimit"
	"github.com/proxea/proxea/internal/rules"
	"github.com/proxea/proxea/internal/sentinel"
	"github.com/proxea/proxea/internal/telemetry"
	"github.com/proxea/proxea/internal/waf"
)

// edgeVersion viaja en cada heartbeat al control.
const edgeVersion = "1.10.0"

func main() {
	cfgPath := flag.String("config", "edge.yaml", "ruta del edge.yaml")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	mgr := config.NewManager(cfg)

	// edge_id = hostname-pid: estable por proceso, único por host.
	host, _ := os.Hostname()
	edgeID := fmt.Sprintf("%s-%d", host, os.Getpid())

	auditPath := cfg.AuditPath
	if auditPath == "" {
		auditPath = "-"
	}
	audit, err := telemetry.Open(auditPath)
	if err != nil {
		log.Fatalf("audit: %v", err)
	}
	defer audit.Close()

	// firewall (nftables o stub). En observe mode no puede salir NINGÚN
	// exec de nft: el ban se registra como hipotético pero jamás se instala.
	fwDryRun := cfg.NftDryRun || cfg.Observe
	fw := firewall.New("inet proxea", cfg.NftSet, cfg.Thresholds.BanSeconds, fwDryRun)
	if !fwDryRun {
		if err := fw.InitRuleset("input", ""); err != nil {
			log.Printf("firewall init (continuando sin L4): %v", err)
		}
	}
	if cfg.Observe {
		log.Printf("OBSERVE MODE: pipeline completo sin enforcement (deny/tarpit/ban L4 son solo telemetría)")
	}

	// control-plane client: pull de reglas + reporte bans/eventos.
	// Si no hay control_token pero sí enroll_token → enrolar una vez
	// y cachear el edge_token para próximos boots.
	controlToken := cfg.ControlToken
	if controlToken == "" && cfg.EnrollToken != "" &&
		cfg.ControlURL != "" && cfg.TenantID != "" {
		controlToken = enrollOrLoad(cfg, edgeID)
	}
	var ctl *control.Client
	if cfg.ControlURL != "" && controlToken != "" && cfg.TenantID != "" {
		ctl = control.New(cfg.ControlURL, cfg.TenantID, controlToken)
	}

	// métricas temprano: el onBan del sentinel cuenta l4ban y el edge
	// la consume para requests/detect — mismo objeto en todo el proceso.
	metrics := proxy.NewMetrics()

	// nb: bans L4 en nftables (nft_bans); se arma tras dynAllow porque
	// el failsafe la consulta. nil = off → el ban queda solo en L7.
	var nb *nftBans
	sent := sentinel.New(sentinel.Thresholds{
		TarpitScore:   cfg.Thresholds.TarpitScore,
		BanScore:      cfg.Thresholds.BanScore,
		BanSeconds:    cfg.Thresholds.BanSeconds,
		GlobalRPS:     cfg.Thresholds.GlobalRPS,
		Decay:         cfg.Thresholds.Decay,
		TarpitSeconds: cfg.Tarpit.Seconds,
	}, func(ip string, until time.Time, score float64, reason string) {
		if cfg.Observe {
			// Ban hipotético: Sentinel conserva banUntil y el evento queda
			// marcado (observed=true, reason=ban:…/ban_active), pero jamás se
			// toca nftables. Tampoco se reporta al control: la tabla bans
			// representa enforcement REAL activo y no tiene marker de
			// hipotético — un would-be ban ahí confundiría operadores y
			// dispararía alertas de ban-storm por bans que nunca existieron.
			// La visibilidad centralizada del would-be ban ya está en el
			// stream de eventos, que es la superficie de evaluación.
			log.Printf("BAN(observado) %s score=%.0f reason=%s hasta %s — sin enforcement",
				ip, score, reason, until.Format(time.RFC3339))
			return
		}
		log.Printf("BAN %s score=%.0f reason=%s hasta %s", ip, score, reason, until.Format(time.RFC3339))
		if err := fw.Ban(ip, until); err != nil {
			log.Printf("fw ban %s: %v", ip, err)
		}
		// ban L4 adicional (opt-in): nb.ban es async y failsafe —
		// jamás banea allowlist/loopback/IP propia ni bloquea aquí.
		if nb != nil {
			nb.ban(ip)
			metrics.Detect("l4ban")
		}
		if ctl != nil {
			go func() {
				if err := ctl.ReportBan(ip, reason, score, until); err != nil {
					log.Printf("control ban report %s: %v", ip, err)
				}
			}()
		}
	})

	// WAF: firmas rápidas siempre; Coraza+OWASP CRS solo si waf_crs o
	// waf_directives lo piden. Blocking exige flag explícita
	// (waf_blocking: true o detection_only: false) — el edge sirve
	// tráfico real: un FP en blocking tira la API en produccion.
	wafMode := waf.DetectionOnly
	wafModeStr := "detection"
	if cfg.WAFBlockingMode() {
		wafMode = waf.Blocking
		wafModeStr = "blocking"
	}
	wafDirectives := cfg.EffectiveWAFDirectives()
	wafe, err := waf.New(wafDirectives, wafMode)
	if err != nil {
		log.Fatalf("waf: %v", err)
	}
	crsOn := "off"
	if strings.Contains(wafDirectives, "@owasp_crs") {
		crsOn = "on"
	}
	log.Printf("waf crs=%s mode=%s", crsOn, wafModeStr)

	var geo *geoip.Resolver
	if cfg.GeoDBPath != "" {
		g, err := geoip.Open(cfg.GeoDBPath, "")
		if err != nil {
			log.Printf("geoip (continuando sin geo): %v", err)
		} else {
			geo = g
			defer geo.Close()
		}
	}

	// ASN/geo sin MaxMind: TSV de iptoasn.com con cache en disco y
	// refresco 24h en background. Sin URL ni cache → nil (off).
	var asnDB *iptoasn.DB
	if cfg.ASNFeedURL != "" || cfg.ASNCache != "" {
		asnDB = iptoasn.New(cfg.ASNFeedURL, cfg.ASNCache, 24*time.Hour)
	}

	feeds := feed.New(30*time.Minute, cfg.FeedURLs)

	// reglas+vhosts pusheados por control: cache en disco + pull
	// periódico. dynAllow recibe la allowlist del pull y la consulta el
	// preflight; dynVhosts la tabla dominio→origin (swap atómico).
	ruleSet := &rules.Holder{}
	dynAllow := &proxy.CIDRs{}
	dynVhosts := &proxy.Vhosts{}
	dynCanaries := &proxy.Canaries{}
	dynCred := &proxy.CredCanaries{}
	// bans L4 opt-in: el failsafe consulta dynAllow (estado vivo del
	// pull) + allow_cidrs del yaml + IPs propias del edge.
	if cfg.NftBans && !cfg.Observe {
		nb = newNftBans(cfg, dynAllow)
		log.Printf("nft_bans: bans L4 en %s %s/%s (ttl %ds)",
			cfg.NftBanTable, cfg.NftBanSet, cfg.NftBanSet6,
			cfg.Thresholds.BanSeconds)
	}
	// originHC: probes health a origins; origin_insecure=true solo para
	// origins self-signed (labs) — default verifica TLS normal.
	originHC := newOriginClient(cfg.OriginInsecure)
	cachedAllow, cachedWarm, cachedCanary, cachedCred, cachedWAF := loadCachedConfig(
		cfg, ruleSet, dynVhosts, dynAllow, dynCanaries, dynCred, sent, wafe,
		wafDirectives, wafMode, cfg.OriginInsecure, cfg.OriginAllowPrivate,
		cfg.GhostMode)
	if ctl != nil {
		go pullLoop(ctl, cfg, ruleSet, sent, dynAllow, dynVhosts,
			dynCanaries, dynCred, wafe, wafDirectives, wafMode, originHC,
			cachedAllow, cachedWarm, cachedCanary, cachedCred, cachedWAF)
	}

	// cola async de eventos → control (nunca bloquea el request path).
	evCh := make(chan telemetry.Event, 4096)
	if ctl != nil {
		go func() {
			for ev := range evCh {
				b, _ := json.Marshal(ev)
				var m map[string]any
				_ = json.Unmarshal(b, &m)
				if err := ctl.ReportEvent(m); err != nil {
					log.Printf("control event: %v", err)
				}
			}
		}()
	}

	if cfg.Mode == "agent" {
		runAgent(cfg, sent, fw)
		return
	}

	backend, err := url.Parse(cfg.Backend)
	if err != nil || backend.Scheme == "" {
		log.Fatalf("backend inválido %q (fail-closed)", cfg.Backend)
	}

	// rutas prefix→backend precompiladas; el backend top-level es el
	// fallback. Log de cada ruta al boot para auditar el routing.
	var routes []proxy.Route
	for _, rt := range cfg.Routes {
		bu, err := url.Parse(rt.Backend)
		if err != nil || bu.Scheme == "" {
			log.Fatalf("ruta %q backend inválido %q (fail-closed)", rt.Prefix, rt.Backend)
		}
		routes = append(routes, proxy.Route{
			Host: rt.Host, Prefix: rt.Prefix, Backend: bu,
		})
		log.Printf("ruta %s%s → %s", rt.Host, rt.Prefix, bu)
	}

	// edge cache v1.6: LRU de estáticos + brotli. nil si el yaml no
	// lo habilita (opt-in — sirve tráfico real, no se activa solo).
	edgeCache := proxy.NewCache(proxy.CacheConf{
		Enabled:  cfg.CacheEnabled,
		MaxBytes: int64(cfg.CacheMaxMB) << 20,
		MaxItem:  int64(cfg.CacheMaxItemKB) << 10,
		DefTTL:   time.Duration(cfg.CacheDefTTLS) * time.Second,
		MaxTTL:   time.Duration(cfg.CacheMaxTTLS) * time.Second,
	})

	edge, err := proxy.New(proxy.Config{
		Backend:      backend,
		Routes:       routes,
		Limiter:      ratelimit.New(cfg.Rate.PerMin, cfg.Rate.Burst, cfg.Thresholds.GlobalRPS),
		Sentinel:     sent,
		WAF:          wafe,
		Geo:          geo,
		IPtoASN:      asnDB,
		Feeds:        feeds,
		Rules:        ruleSet,
		DynAllow:     dynAllow,
		Vhosts:       dynVhosts,
		Canaries:     dynCanaries,
		CredCanaries: dynCred,
		Cache:        edgeCache,
		Metrics:      metrics,
		Reporter: func(ev telemetry.Event) {
			select {
			case evCh <- ev:
			default: // cola llena → se descarta (nunca frenar el edge)
			}
		},
		Audit:                audit,
		Secret:               firstNonEmpty(cfg.EdgeSecret, cfg.AdminToken),
		MaxBodyKB:            int(cfg.Rate.MaxBody / 1024),
		AllowedMeth:          cfg.AllowedMeth,
		TarpitSecs:           cfg.Tarpit.Seconds,
		AllowCIDRs:           cfg.AllowCIDRs,
		Honeypots:            cfg.HoneypotPaths,
		Observe:              cfg.Observe,
		MazeEnabled:          cfg.MazeEnabled,
		MazePrefix:           cfg.MazePrefix,
		MazeSeed:             cfg.MazeSeed,
		MazeDelayMS:          cfg.MazeDelayMS,
		MazeLinks:            cfg.MazeLinks,
		MazeRobots:           cfg.MazeRobots,
		PrivatePaths:         cfg.PrivatePaths,
		PrivateCIDRs:         cfg.PrivateCIDRs,
		JSChallenge:          cfg.JSChallenge,
		ChallengeSecret:      cfg.ChallengeSecret,
		ChallengeDifficulty:  cfg.ChallengeDifficulty,
		Enum404Burst:         cfg.Enum404BurstVal(),
		Enum404WindowS:       cfg.Enum404WindowS,
		AuthPostBurst:        cfg.AuthPostBurstVal(),
		AuthPostWindowS:      cfg.AuthPostWindowS,
		AuthPaths:            cfg.AuthPaths,
		Botshape:             cfg.BotshapeEnabled(),
		Ghost:                cfg.GhostMode,
		GhostProfile:         cfg.GhostProfile,
		GhostJitterMS:        cfg.GhostJitterMS,
		GhostPassUpstream404: cfg.GhostPassUpstream404,
	})
	if err != nil {
		log.Fatalf("edge: %v", err)
	}

	// heartbeat cada 30s: liveness + reglas activas + rps_1m.
	// Goroutine propia — jamás en el request path.
	if ctl != nil {
		go heartbeatLoop(ctl, edgeID, ruleSet, metrics)
	}

	// health de origins cada 30s → /_proxea/status (vhosts[].up) +
	// proxea_origin_up. Con tabla vacía el tick es casi gratis.
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for range t.C {
			dynVhosts.CheckOrigins(originHC)
		}
	}()

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           edge,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		// ConnContext expone la shimConn al handler — el marcado de
		// bloques canónicos nginx (denies ghost) depende de él.
		ConnContext: nginxshim.ConnContext,
	}

	// admin API local (status/metrics/reload) — bind localhost only
	admin := &http.Server{
		Addr: cfg.AdminListen,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !localOnly(r) {
				writeAdminDeny(w)
				return
			}
			switch r.URL.Path {
			case "/_proxea/status":
				edge.StatusHandler(w, r)
			case "/_proxea/metrics":
				edge.MetricsHandler(w, r)
			case "/_proxea/reload":
				if r.Method != "POST" {
					writeAdminDeny(w)
					return
				}
				if err := mgr.Reload(*cfgPath); err != nil {
					http.Error(w, err.Error(), 400)
					return
				}
				w.Write([]byte(`{"status":"reloaded"}`))
			case "/_proxea/cache":
				// purge del edge cache (v1.6): POST vacía el LRU.
				// GET devuelve stats sin tocar nada.
				if edgeCache == nil {
					writeAdminDeny(w)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if r.Method == "POST" {
					fmt.Fprintf(w, `{"status":"purged","entries":%d}`, edgeCache.Purge())
					return
				}
				items, used, maxB, hits, misses := edgeCache.Stats()
				fmt.Fprintf(w, `{"items":%d,"bytes":%d,"max_bytes":%d,"hits":%d,"misses":%d}`,
					items, used, maxB, hits, misses)
			case "/_proxea/fingerprint":
				// self-audit v1.7: probea el propio data-plane y lista
				// todo lo que delata "hay un proxy aquí" (ghost mode).
				ghostAuditHandler(cfg.Listen)(w, r)
			default:
				writeAdminDeny(w)
			}
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	if cfg.AdminListen != "" {
		go func() {
			log.Printf("admin api en %s", cfg.AdminListen)
			if err := admin.ListenAndServe(); err != http.ErrServerClosed {
				log.Printf("admin: %v", err)
			}
		}()
	}

	// ACME: TLS on-demand para los dominios de los vhosts vigentes
	// (HostPolicy consulta la tabla en cada ClientHello). El listener
	// en cfg.Listen sigue igual — HTTP interno / detrás de nginx.
	if cfg.ACME.Enabled {
		go serveACME(cfg, edge, dynVhosts)
	}

	// hot-reload con SIGHUP
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		for s := range sig {
			if s == syscall.SIGHUP {
				if err := mgr.Reload(*cfgPath); err != nil {
					log.Printf("reload falló (conservo config): %v", err)
				} else {
					log.Printf("config recargada")
				}
			} else {
				srv.Close()
				admin.Close()
				return
			}
		}
	}()

	log.Printf("proxea-edge %s v%s id=%s escuchando en %s → %s (tarpit=%.0f ban=%.0f vhosts=%d acme=%v)",
		cfg.Mode, edgeVersion, edgeID, cfg.Listen, backend,
		cfg.Thresholds.TarpitScore, cfg.Thresholds.BanScore,
		len(dynVhosts.Domains()), cfg.ACME.Enabled)
	// Listener explícito envuelto en el nginxshim: enforcement de
	// protocolo byte-exacto nginx (414/400/505/0.9) antes de que Go
	// parsee, y sustitución de headers canónicos en las denies ghost.
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		log.Fatalf("edge listen: %v", err)
	}
	if err := srv.Serve(nginxshim.Wrap(ln)); err != http.ErrServerClosed {
		log.Fatalf("edge: %v", err)
	}
}

// pullLoop jala /v1/edges/{t}/config cada control_pull_seconds y hace
// swap atómico del set de reglas + tabla de vhosts. Persiste un sobre
// {rules,vhosts,allowlist,warm,canary_paths,waf_directives} en cache
// para que el edge arranque con el último estado efectivo aunque el
// control esté caído.
// Además aplica warm (reputación semilla), allowlist dinámica,
// canary_paths (trampa L7) y waf_directives (virtual patching — se
// concatenan tras las del yaml y recompilan Coraza con swap atómico).
// lastAllow/lastWarm/lastCanary/lastWAF arrancan con lo hidratado del
// cache (estado efectivo, no solo lo del último pull).
func pullLoop(ctl *control.Client, cfg *config.Config, h *rules.Holder,
	sent *sentinel.Sentinel, allow *proxy.CIDRs, vhosts *proxy.Vhosts,
	canaries *proxy.Canaries, cred *proxy.CredCanaries,
	wafe *waf.Engine, wafBase string,
	wafMode waf.Mode, originHC *http.Client,
	lastAllow []control.AllowEntry, lastWarm []control.WarmEntry,
	lastCanary, lastCred []string, lastWAF *string) {
	every := 60 * time.Second
	if cfg.ControlPullSeconds > 0 {
		every = time.Duration(cfg.ControlPullSeconds) * time.Second
	}
	pull := func() {
		pcfg, err := ctl.PullConfig()
		if err != nil {
			log.Printf("pull config: %v (conservo reglas)", err)
			return
		}
		raw, _ := json.Marshal(pcfg.Rules)
		var rr []rules.Rule
		if err := json.Unmarshal(raw, &rr); err != nil {
			log.Printf("pull config: reglas inválidas: %v", err)
			return
		}
		h.Put(rules.Compile(rr))
		// vhosts del control: solo si el campo vino presente
		// (ausente → conserva la tabla vigente; [] → la vacía).
		if vhosts != nil && pcfg.Vhosts != nil {
			specs := make([]proxy.VhostSpec, 0, len(pcfg.Vhosts))
			for _, v := range pcfg.Vhosts {
				specs = append(specs, proxy.VhostSpec{
					Domain:       v.Domain,
					OriginURL:    v.OriginURL,
					OriginSecret: v.OriginSecret,
				})
			}
			m, warns := proxy.CompileVhosts(specs, cfg.OriginInsecure,
				cfg.OriginAllowPrivate, cfg.GhostMode,
				proxy.Rewrite404Decide(cfg.GhostMode, cfg.GhostProfile, cfg.GhostPassUpstream404))
			for _, w := range warns {
				log.Printf("pull vhost: %s", w)
			}
			vhosts.Set(m)
			// probe inmediato: el status refleja up/down sin esperar
			// al tick de 30s del health loop.
			go vhosts.CheckOrigins(originHC)
		}
		// warm-start: reputación semilla — nunca baja un score vivo.
		seeded := 0
		for _, w := range pcfg.Warm {
			if w.IP != "" && w.Score > 0 {
				sent.SeedScore(w.IP, w.Score)
				seeded++
			}
		}
		if pcfg.Warm != nil {
			lastWarm = pcfg.Warm
		}
		// allowlist del control: solo si el campo vino presente
		// (ausente → conserva la lista vigente).
		if allow != nil && pcfg.Allowlist != nil {
			lastAllow = pcfg.Allowlist
			var nets []*net.IPNet
			for _, a := range pcfg.Allowlist {
				if _, n, err := net.ParseCIDR(strings.TrimSpace(a.CIDR)); err == nil {
					nets = append(nets, n)
				} else {
					log.Printf("allowlist cidr inválido %q (ignorado)", a.CIDR)
				}
			}
			allow.Set(nets)
		}
		// canary_paths del control: misma semántica — ausente conserva,
		// [] explícito vacía la trampa. Swap atómico del holder.
		if canaries != nil && pcfg.CanaryPaths != nil {
			lastCanary = pcfg.CanaryPaths
			canaries.Set(pcfg.CanaryPaths)
		}
		// cred_canaries del control (v1.6): misma semántica — ausente
		// conserva los marcadores vigentes, [] explícito los vacía.
		if cred != nil && pcfg.CredCanaries != nil {
			lastCred = pcfg.CredCanaries
			cred.Set(pcfg.CredCanaries)
		}
		// waf_directives del control (virtual patching): solo si el
		// campo vino y CAMBIÓ vs el estado efectivo → rebuild Coraza
		// con yaml + control (yaml primero) y swap atómico. Un build
		// fallido loggea y conserva el WAF vigente (fail-safe).
		if wafe != nil && pcfg.WAFDirectives != nil {
			cur := *pcfg.WAFDirectives
			if lastWAF == nil || *lastWAF != cur {
				combined := combineWAFDirectives(wafBase, cur, wafMode)
				if err := wafe.Reload(combined); err != nil {
					log.Printf("pull waf_directives inválidas: %v (conservo WAF)", err)
				} else {
					cp := cur
					lastWAF = &cp
					log.Printf("pull: waf_directives del control aplicadas (%d bytes efectivos)",
						len(combined))
				}
				// patch engine: SOLO las directivas del control con
				// SecRuleEngine On forzado — el virtual patching
				// bloquea aunque el engine principal esté en
				// detection_only. Swap independiente del main: un
				// fallo aquí conserva el patch vigente y ya se aplicó
				// el main si pudo.
				if err := wafe.ReloadPatch(cur); err != nil {
					log.Printf("pull waf_directives patch inválidas: %v (conservo patch)", err)
				}
			}
		}
		// cache sobre unificado: estado EFECTIVO (no solo lo que vino
		// en este pull) — si el control omite un campo, se persiste lo
		// que el edge sigue aplicando.
		if cfg.ConfigCache != "" {
			env := cacheFile{
				Rules:        rr,
				Allowlist:    lastAllow,
				Warm:         lastWarm,
				CanaryPaths:  lastCanary,
				CredCanaries: lastCred,
				WAFDir:       lastWAF,
			}
			if vhosts != nil {
				env.Vhosts = vhosts.Specs()
			}
			if rawEnv, err := json.Marshal(env); err == nil {
				if err := os.WriteFile(cfg.ConfigCache, rawEnv, 0o600); err != nil {
					log.Printf("cache config: %v", err)
				}
			}
		}
		nVh := 0
		if vhosts != nil {
			nVh = len(vhosts.Domains())
		}
		log.Printf("pull config: %d reglas activas, %d warm, %d allowlist, %d vhosts, %d canaries, %d cred-canaries",
			len(rr), seeded, len(lastAllow), nVh, len(lastCanary), len(lastCred))
	}
	pull()
	t := time.NewTicker(every)
	defer t.Stop()
	for range t.C {
		pull()
	}
}

// combineWAFDirectives arma el set seclang efectivo para el rebuild de
// virtual patching: directivas del yaml primero, las del control
// después (así el control puede añadir SecRule nuevas y aún ver lo que
// el operador definió). Si el set combinado no trae SecRuleEngine, se
// apéndice el del modo efectivo — una directiva del control sin engine
// no deja al WAF en un modo ambiguo.
func combineWAFDirectives(base, extra string, mode waf.Mode) string {
	out := strings.TrimSpace(base)
	if ex := strings.TrimSpace(extra); ex != "" {
		if out != "" {
			out += "\n"
		}
		out += ex
	}
	if out != "" && !strings.Contains(out, "SecRuleEngine") {
		engine := "DetectionOnly"
		if mode == waf.Blocking {
			engine = "On"
		}
		out += "\nSecRuleEngine " + engine
	}
	return out
}

// heartbeatLoop reporta liveness al control cada 30s + los deltas de
// metering por vhost desde el último latido (v1.6). Si el control está
// caído los deltas se reinyectan — metering best-effort sin fugas.
// Error → solo log.
func heartbeatLoop(ctl *control.Client, edgeID string, h *rules.Holder, m *proxy.Metrics) {
	beat := func() {
		rows := m.MeterDeltas()
		var meter []control.MeterDelta
		for _, r := range rows {
			meter = append(meter, control.MeterDelta{
				Domain:   r.Domain,
				Requests: r.Requests,
				BytesIn:  r.BytesIn,
				BytesOut: r.BytesOut,
			})
		}
		err := ctl.Heartbeat(control.HeartbeatBody{
			EdgeID:     edgeID,
			Version:    edgeVersion,
			UptimeS:    int64(m.Uptime()),
			RulesCount: h.Len(),
			RPS1m:      m.RPS1m(),
			Meter:      meter,
		})
		if err != nil {
			m.MeterRestore(rows) // control caído: deltas al próximo latido
			log.Printf("heartbeat: %v", err)
		}
	}
	beat() // primer latido inmediato al boot
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for range t.C {
		beat()
	}
}

// enrollOrLoad obtiene el edge_token: primero del cache en disco
// (boot posterior), si no → POST /v1/edges/enroll y se persiste.
func enrollOrLoad(cfg *config.Config, edgeID string) string {
	p := tokenCachePath(cfg)
	if raw, err := os.ReadFile(p); err == nil {
		if tok := strings.TrimSpace(string(raw)); tok != "" {
			log.Printf("edge_token desde cache %s", p)
			return tok
		}
	}
	tok, err := control.Enroll(cfg.ControlURL, cfg.TenantID, cfg.EnrollToken, edgeID)
	if err != nil {
		log.Printf("enroll falló (edge sin control): %v", err)
		return ""
	}
	if err := os.WriteFile(p, []byte(tok), 0o600); err != nil {
		log.Printf("enroll token cache: %v", err)
	}
	log.Printf("edge enrolado (edge_id=%s): token en %s", edgeID, p)
	return tok
}

// tokenCachePath: el edge_token vive junto al config_cache; sin
// config_cache → archivo propio en el cwd del servicio.
func tokenCachePath(cfg *config.Config) string {
	if cfg.ConfigCache != "" {
		return cfg.ConfigCache + ".token"
	}
	return "edge.token.cache"
}

// cacheFile es el sobre persistido en config_cache (v1.4): reglas +
// vhosts + allowlist + warm + canary_paths + waf_directives del
// último estado efectivo. El formato v1.1 (array pelado de reglas)
// se sigue leyendo como fallback.
type cacheFile struct {
	Rules        []rules.Rule         `json:"rules"`
	Vhosts       []proxy.VhostSpec    `json:"vhosts,omitempty"`
	Allowlist    []control.AllowEntry `json:"allowlist,omitempty"`
	Warm         []control.WarmEntry  `json:"warm,omitempty"`
	CanaryPaths  []string             `json:"canary_paths,omitempty"`
	CredCanaries []string             `json:"cred_canaries,omitempty"`
	WAFDir       *string              `json:"waf_directives,omitempty"`
}

// loadCachedConfig hidrata holders con el último pull bueno (boot con
// control caído o reinicio rápido): reglas, vhosts, allowlist, warm,
// canary_paths y waf_directives (virtual patching reaplicado con el
// mismo fail-safe del pull — un sobre con seclang mala solo loggea).
// Devuelve allow/warm/canary/waf para que pullLoop parta del estado
// efectivo.
func loadCachedConfig(cfg *config.Config, h *rules.Holder, vh *proxy.Vhosts,
	allow *proxy.CIDRs, canaries *proxy.Canaries, cred *proxy.CredCanaries,
	sent *sentinel.Sentinel,
	wafe *waf.Engine, wafBase string, wafMode waf.Mode,
	insecure, allowPrivate, ghost bool) (
	[]control.AllowEntry, []control.WarmEntry, []string, []string, *string) {
	if cfg.ConfigCache == "" {
		return nil, nil, nil, nil, nil
	}
	raw, err := os.ReadFile(cfg.ConfigCache)
	if err != nil {
		return nil, nil, nil, nil, nil
	}
	var env cacheFile
	if err := json.Unmarshal(raw, &env); err != nil {
		// formato v1.1: array pelado de reglas
		var rr []rules.Rule
		if err2 := json.Unmarshal(raw, &rr); err2 != nil {
			log.Printf("cache reglas inválido (ignorado): %v", err)
			return nil, nil, nil, nil, nil
		}
		env.Rules = rr
	}
	h.Put(rules.Compile(env.Rules))
	if vh != nil && len(env.Vhosts) > 0 {
		m, warns := proxy.CompileVhosts(env.Vhosts, insecure, allowPrivate, ghost,
			proxy.Rewrite404Decide(cfg.GhostMode, cfg.GhostProfile, cfg.GhostPassUpstream404))
		for _, w := range warns {
			log.Printf("cache vhost: %s", w)
		}
		vh.Set(m)
	}
	if allow != nil && len(env.Allowlist) > 0 {
		var nets []*net.IPNet
		for _, a := range env.Allowlist {
			if _, n, err := net.ParseCIDR(strings.TrimSpace(a.CIDR)); err == nil {
				nets = append(nets, n)
			}
		}
		allow.Set(nets)
	}
	if canaries != nil && len(env.CanaryPaths) > 0 {
		canaries.Set(env.CanaryPaths)
	}
	if cred != nil && len(env.CredCanaries) > 0 {
		cred.Set(env.CredCanaries)
	}
	if wafe != nil && env.WAFDir != nil {
		combined := combineWAFDirectives(wafBase, *env.WAFDir, wafMode)
		if err := wafe.Reload(combined); err != nil {
			log.Printf("cache waf_directives inválidas (ignoradas): %v", err)
		}
		// patch engine del cache: mismo fail-safe independiente —
		// solo directivas del control, SecRuleEngine On forzado.
		if err := wafe.ReloadPatch(*env.WAFDir); err != nil {
			log.Printf("cache waf_directives patch inválidas (ignoradas): %v", err)
		}
	}
	if sent != nil {
		for _, w := range env.Warm {
			if w.IP != "" && w.Score > 0 {
				sent.SeedScore(w.IP, w.Score)
			}
		}
	}
	log.Printf("cache: %d reglas, %d vhosts, %d allowlist, %d warm, %d canaries, %d cred-canaries",
		len(env.Rules), len(env.Vhosts), len(env.Allowlist), len(env.Warm),
		len(env.CanaryPaths), len(env.CredCanaries))
	return env.Allowlist, env.Warm, env.CanaryPaths, env.CredCanaries, env.WAFDir
}

// newOriginClient: http.Client para los probes health a origins de
// vhosts. insecure=true solo con origin_insecure explícito en el yaml
// (labs self-signed); default verifica TLS — un cert malo del origin
// se marca down, nunca pasa callado.
func newOriginClient(insecure bool) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if insecure {
		//nolint:gosec // opt-in explícito vía origin_insecure
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // un redirect ya dice "up"
		},
	}
}

func localOnly(r *http.Request) bool {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func writeAdminDeny(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(403)
	fmt.Fprint(w, `{"status":"denied","message":"No autorizado."}`)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// runAgent: modo agente — solo reporta bans/telemetría al control,
// sin exponer proxy. V1: standby hasta señal.
func runAgent(cfg *config.Config, sent *sentinel.Sentinel, fw *firewall.Nft) {
	log.Printf("proxea-agent en standby (control %s)", cfg.ControlURL)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	<-sig
}
