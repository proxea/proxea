package waf

import (
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckURI_Clean(t *testing.T) {
	for _, u := range []string{
		"/", "/api/login", "/assets/app.js?v=2", "/u/avatar%20upload.png",
	} {
		if hit := CheckURI(u); hit != "" {
			t.Fatalf("%s matcheo %s, esperaba limpio", u, hit)
		}
	}
}

func TestCheckURI_Hits(t *testing.T) {
	cases := map[string]string{
		"/../../etc/passwd":                    "traversal",
		"/%2e%2e%2f%2e%2e%2fetc/passwd":        "traversal",
		"/x?u=php://input":                     "php_rce",
		"/run?c=/bin/sh%20-c%20id":             "rce_shell",
		"/q?id=1%20union%20select%20user,pass": "sqli_meta",
		"/q?id=1%2520union%2520select%25201--": "sqli_meta", // doble encode
		"/s?x=<script>alert(1)</script>":       "xss_tag",
		"/fetch?u=file:///etc/passwd":          "proto_smuggle",
		"/.env":                                "env_leak",
		"/wp-config.php.bak":                   "env_leak",
		"/POWERSHELL.exe":                      "rce_shell", // case-insensitive
	}
	for uri, want := range cases {
		if got := CheckURI(uri); got != want {
			t.Errorf("%s → %q, esperaba %q", uri, got, want)
		}
	}
}

func TestEngine_NoCoraza(t *testing.T) {
	e, err := New("", DetectionOnly)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "http://x/../../etc/passwd", nil)
	req.RemoteAddr = "1.2.3.4:5555"
	res := e.Inspect(req, httptest.NewRecorder())
	if res.FastHit != "traversal" || !res.Blocked {
		t.Fatalf("firma rapida no bloqueo: %+v", res)
	}
}

func TestEngine_DetectionVsBlocking(t *testing.T) {
	directives := strings.Join([]string{
		"SecRuleEngine On",
		`SecRule REQUEST_URI "@contains /atak" "id:100,phase:1,deny,status:403"`,
	}, "\n")

	// DetectionOnly: Coraza observa, nunca bloquea por regla.
	det, err := New(directives, DetectionOnly)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "http://x/atak", nil)
	req.RemoteAddr = "9.9.9.9:443"
	res := det.Inspect(req, httptest.NewRecorder())
	if !res.CorazaHit {
		t.Fatalf("coraza no interrumpio en detection_only: %+v", res)
	}
	if res.Blocked {
		t.Fatalf("detection_only bloqueo request: %+v", res)
	}
	if len(res.Matched) == 0 {
		t.Fatalf("sin reglas matcheadas: %+v", res)
	}

	// Blocking: la misma request se corta.
	blk, err := New(directives, Blocking)
	if err != nil {
		t.Fatal(err)
	}
	res = blk.Inspect(req, httptest.NewRecorder())
	if !res.CorazaHit || !res.Blocked {
		t.Fatalf("blocking no corto: %+v", res)
	}
}

// Directivas del CRS completo (OWASP coreruleset v4 embebido) — el
// equivalente a waf_crs: true en el yaml. Preludio en línea con el
// setup mínimo del coraza.conf-recommended (el archivo embebido trae
// SecRequestBodyJsonDepthLimit que coraza v3.3.3 no parsea).
const crsBase = "SecRequestBodyAccess On\n" +
	`SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"` + "\n" +
	"SecRequestBodyLimit 13107200\n" +
	"SecRequestBodyLimitAction ProcessPartial\n" +
	"Include @crs-setup.conf.example\n" +
	"Include @owasp_crs/*.conf\n"

func crsDirectives(engine string) string {
	return crsBase + "SecRuleEngine " + engine
}

// TestEngine_CRS_SQLiURI: SQLi en query string. El payload no pega en
// las firmas rápidas (sin union/sleep/etc) → cualquier match es CRS.
func TestEngine_CRS_SQLiURI(t *testing.T) {
	const uri = "http://x/search?q=%27%20OR%201%3D1--"

	det, err := New(crsDirectives("DetectionOnly"), DetectionOnly)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", uri, nil)
	req.RemoteAddr = "9.9.9.9:443"
	res := det.Inspect(req, httptest.NewRecorder())
	if len(res.Matched) == 0 {
		t.Fatalf("CRS no matcheó SQLi en URI: %+v", res)
	}
	if res.Blocked {
		t.Fatalf("detection_only bloqueó: %+v", res)
	}

	blk, err := New(crsDirectives("On"), Blocking)
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest("GET", uri, nil)
	req.RemoteAddr = "9.9.9.9:443"
	res = blk.Inspect(req, httptest.NewRecorder())
	if !res.CorazaHit || !res.Blocked {
		t.Fatalf("CRS blocking no cortó SQLi URI: %+v", res)
	}
}

// TestEngine_CRS_JSONBody: POST application/json con SQLi en un campo.
// Exige SecRequestBodyAccess + requestBodyProcessor=JSON del
// recommended — si el body no llega al tx, no hay match.
func TestEngine_CRS_JSONBody(t *testing.T) {
	const payload = `{"q":"' OR 1=1--"}`

	det, err := New(crsDirectives("DetectionOnly"), DetectionOnly)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "http://x/api",
		strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "9.9.9.9:443"
	res := det.Inspect(req, httptest.NewRecorder())
	if len(res.Matched) == 0 {
		t.Fatalf("CRS no matcheó SQLi en body JSON: %+v", res)
	}
	// el body debe seguir intacto para el proxy
	rest, err := io.ReadAll(req.Body)
	if err != nil || string(rest) != payload {
		t.Fatalf("Inspect consumió el body (%q, %v)", rest, err)
	}

	blk, err := New(crsDirectives("On"), Blocking)
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest("POST", "http://x/api",
		strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "9.9.9.9:443"
	res = blk.Inspect(req, httptest.NewRecorder())
	if !res.CorazaHit || !res.Blocked {
		t.Fatalf("CRS blocking no cortó SQLi JSON: %+v", res)
	}
}

// TestEngine_CRS_CleanRequest: request legítimo no dispara nada
// disruptivo. OJO: Matched SIEMPRE trae reglas de init/scoring del CRS
// (901xxx, 949xxx, 980xxx) que "matchean" en todo request — lo que no
// puede haber es FastHit, CorazaHit ni Blocked.
func TestEngine_CRS_CleanRequest(t *testing.T) {
	blk, err := New(crsDirectives("On"), Blocking)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "http://x/api/users/me?session=abc123", nil)
	req.Header.Set("User-Agent", "mobile-app/2.1")
	req.RemoteAddr = "9.9.9.9:443"
	res := blk.Inspect(req, httptest.NewRecorder())
	if res.FastHit != "" || res.CorazaHit || res.Blocked {
		t.Fatalf("request limpio cortado/marcado: %+v", res)
	}
	// y ninguna interrupción llegó al upstream (los IDs *013/*014 en
	// Matched son contadores/setup del CRS, no detecciones de ataque)
	for _, m := range res.Matched {
		if m == "rule:949110" || m == "rule:949111" { // inbound anomaly scoring
			t.Fatalf("request limpio con anomaly blocking: %+v", res)
		}
	}
}

// TestEngine_Reload: virtual patching — recompilar Coraza con nuevas
// directivas y swap atómico. Un build malo conserva el WAF vigente;
// "" apaga Coraza y deja solo firmas rápidas.
func TestEngine_Reload(t *testing.T) {
	e, err := New("", Blocking)
	if err != nil {
		t.Fatal(err)
	}
	if e.HasCoraza() {
		t.Fatal("engine vacío no debió tener Coraza")
	}
	mkReq := func(uri string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", uri, nil)
		req.RemoteAddr = "9.9.9.9:443"
		w := httptest.NewRecorder()
		e.Inspect(req, w)
		return w
	}
	inspect := func(uri string) InspectResult {
		req := httptest.NewRequest("GET", uri, nil)
		req.RemoteAddr = "9.9.9.9:443"
		return e.Inspect(req, httptest.NewRecorder())
	}
	_ = mkReq

	// /atak libre hasta que llega la directiva del "control"
	if res := inspect("http://x/atak"); res.Blocked {
		t.Fatal("/atak bloqueado sin directivas")
	}
	err = e.Reload("SecRuleEngine On\n" +
		`SecRule REQUEST_URI "@contains /atak" "id:100,phase:1,deny,status:403"`)
	if err != nil {
		t.Fatalf("reload con directivas válidas falló: %v", err)
	}
	if !e.HasCoraza() {
		t.Fatal("reload no cargó Coraza")
	}
	res := inspect("http://x/atak")
	if !res.CorazaHit || !res.Blocked {
		t.Fatalf("directiva del control no aplica tras reload: %+v", res)
	}

	// build roto → error y el WAF anterior se conserva (fail-safe)
	if err := e.Reload("SecBogusDirective On\n"); err == nil {
		t.Fatal("reload con directivas inválidas no falló")
	}
	res = inspect("http://x/atak")
	if !res.CorazaHit || !res.Blocked {
		t.Fatal("build fallido perdió el WAF vigente")
	}

	// reload "" → Coraza off, quedan solo firmas rápidas
	if err := e.Reload(""); err != nil {
		t.Fatalf("reload a vacío falló: %v", err)
	}
	if e.HasCoraza() {
		t.Fatal("reload a vacío no apagó Coraza")
	}
	if res := inspect("http://x/atak"); res.Blocked {
		t.Fatal("Coraza siguió bloqueando tras reload a vacío")
	}
}

// TestEngine_CRS_FormBody: body urlencoded también se inspecciona
// (ARGS_POST sin JSON processor).
func TestEngine_CRS_FormBody(t *testing.T) {
	det, err := New(crsDirectives("DetectionOnly"), DetectionOnly)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "http://x/login",
		strings.NewReader("user=admin&pass=%27%20OR%201%3D1--"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "9.9.9.9:443"
	res := det.Inspect(req, httptest.NewRecorder())
	if len(res.Matched) == 0 {
		t.Fatalf("CRS no matcheó SQLi urlencoded: %+v", res)
	}
}

// TestEngine_PatchBlocksInDetection: el patch engine (solo directivas
// del control) bloquea aunque el engine principal esté en
// detection_only — virtual patching real, no shadow. Sin match pasa;
// patch off → nil, cero overhead.
func TestEngine_PatchBlocksInDetection(t *testing.T) {
	e, err := New(crsDirectives("DetectionOnly"), DetectionOnly)
	if err != nil {
		t.Fatal(err)
	}
	inspect := func(uri string) InspectResult {
		req := httptest.NewRequest("GET", uri, nil)
		req.RemoteAddr = "9.9.9.9:443"
		return e.Inspect(req, httptest.NewRecorder())
	}

	// sin patch el engine está en detection: /atak observa, no corta
	if res := inspect("http://x/atak"); res.Blocked || res.PatchHit {
		t.Fatalf("/atak no debió bloquear sin patch: %+v", res)
	}

	// llega la directiva del control → patch deny
	if err := e.ReloadPatch(
		`SecRule REQUEST_URI "@contains /atak" "id:100,phase:1,deny,status:403"`); err != nil {
		t.Fatalf("reload patch válido falló: %v", err)
	}
	if !e.HasPatch() {
		t.Fatal("patch engine no cargó")
	}
	res := inspect("http://x/atak")
	if !res.Blocked || !res.PatchHit {
		t.Fatalf("patch no bloqueó en detection_only: %+v", res)
	}
	if res.PatchID != 100 {
		t.Fatalf("patch id no visible: got %d", res.PatchID)
	}
	// el deny del patch NO vino del main (sigue en detection)
	if res.CorazaHit {
		t.Fatalf("el main no debió interrumpir: %+v", res)
	}

	// request que no matchea el patch pasa (y una regla del control
	// que no llegó — disabled — no bloquea)
	if res := inspect("http://x/legit"); res.Blocked || res.PatchHit {
		t.Fatalf("request limpio bloqueado por patch: %+v", res)
	}
	if res := inspect("http://x/otro"); res.Blocked {
		t.Fatalf("regla ausente del control bloqueó: %+v", res)
	}

	// patch inválido → error y conserva el vigente (fail-safe)
	if err := e.ReloadPatch("SecBogusDirective On\n"); err == nil {
		t.Fatal("patch inválido no falló")
	}
	if res := inspect("http://x/atak"); !res.Blocked {
		t.Fatal("patch fallido perdió el patch vigente")
	}

	// patch "" → off: nil, cero overhead; /atak vuelve a pasar
	if err := e.ReloadPatch(""); err != nil {
		t.Fatalf("patch off falló: %v", err)
	}
	if e.HasPatch() {
		t.Fatal("patch no se apagó con reload vacío")
	}
	if res := inspect("http://x/atak"); res.Blocked || res.PatchHit {
		t.Fatalf("/atak bloqueado sin patch engine: %+v", res)
	}
}

// TestEngine_PatchBodyRule: el patch también ve el body (fase 2) —
// el preludio SecRequestBodyAccess On lo habilita sin CRS.
func TestEngine_PatchBodyRule(t *testing.T) {
	e, err := New("SecRuleEngine DetectionOnly", DetectionOnly)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.ReloadPatch(
		`SecRule REQUEST_BODY "@contains evil=1" "id:101,phase:2,deny,status:403"`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "http://x/api",
		strings.NewReader("a=1&evil=1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "9.9.9.9:443"
	res := e.Inspect(req, httptest.NewRecorder())
	if !res.Blocked || !res.PatchHit || res.PatchID != 101 {
		t.Fatalf("patch fase 2 no bloqueó: %+v", res)
	}
}

// TestEngine_NoiseFilter: Matched no trae setup del CRS (900xxx) ni
// internas de coraza (200xxx) — solo reglas de ataque reales.
func TestEngine_NoiseFilter(t *testing.T) {
	det, err := New(crsDirectives("DetectionOnly"), DetectionOnly)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET",
		"http://x/search?q=%27%20OR%201%3D1--", nil)
	req.RemoteAddr = "9.9.9.9:443"
	res := det.Inspect(req, httptest.NewRecorder())
	attack := false
	for _, m := range res.Matched {
		var id int
		if _, err := fmt.Sscanf(m, "rule:%d", &id); err != nil {
			t.Fatalf("matched mal formateado: %q", m)
		}
		if (id >= 900000 && id <= 909999) || (id >= 200000 && id <= 200999) {
			t.Fatalf("ruido setup/interno en Matched: %s", m)
		}
		if id >= 910000 {
			attack = true
		}
	}
	if !attack {
		t.Fatalf("sin regla de ataque real en Matched: %v", res.Matched)
	}
}
