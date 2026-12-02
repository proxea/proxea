package proxy

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func testMaze() *maze {
	return newMaze("/articles/", "test-seed", 0, 16)
}

// El determinismo es LA propiedad del maze: si las páginas cambian entre
// fetches el crawler detecta el generador; si cambian entre reboots el
// maze delata que no es contenido estático.
func TestMazeDeterministic(t *testing.T) {
	m := testMaze()
	p := "/articles/amber-harvest-quiet"
	a := m.render(p)
	b := m.render(p)
	if !bytes.Equal(a, b) {
		t.Fatal("mismo path, distinto render — el maze delata el generador")
	}
	// y entre instancias con el mismo seed (reboot del edge):
	m2 := testMaze()
	c := m2.render(p)
	if !bytes.Equal(a, c) {
		t.Fatal("mismo seed, distinta instancia — el maze cambia al reiniciar")
	}
}

// Seeds distintos = universos distintos (cada operador tiene su maze).
func TestMazeSeedDiverges(t *testing.T) {
	a := newMaze("/articles/", "seed-a", 0, 16).render("/articles/x-y")
	b := newMaze("/articles/", "seed-b", 0, 16).render("/articles/x-y")
	if bytes.Equal(a, b) {
		t.Fatal("seeds distintos sirven la misma página")
	}
}

// Los links son la trampa: todos dentro del prefijo, ninguno externo,
// ninguno a la misma página (loop trivial detectable).
func TestMazeLinksStayInside(t *testing.T) {
	m := testMaze()
	paths := []string{
		"/articles/amber-harvest",
		"/articles/x",
		"/articles/quarry-tide-ember-12",
	}
	href := regexp.MustCompile(`href="([^"]+)"`)
	for _, p := range paths {
		body := string(m.render(p))
		links := href.FindAllStringSubmatch(body, -1)
		if len(links) < 8 {
			t.Fatalf("%s: solo %d links — trampa poco profunda", p, len(links))
		}
		for _, l := range links {
			if !strings.HasPrefix(l[1], "/articles/") {
				t.Fatalf("%s: link fuera del maze: %s", p, l[1])
			}
			if l[1] == p {
				t.Fatalf("%s: self-link — loop trivial detectable", p)
			}
		}
	}
}

// El laberinto es infinito: los links de una página resuelven a páginas
// que a su vez tienen más links (2 niveles de profundidad basta para
// probar la propiedad recursiva).
func TestMazeInfiniteRecursion(t *testing.T) {
	m := testMaze()
	href := regexp.MustCompile(`href="([^"]+)"`)
	body := string(m.render("/articles/start-here"))
	links := href.FindAllStringSubmatch(body, -1)
	if len(links) == 0 {
		t.Fatal("sin links en raíz")
	}
	// segundo nivel: cada link hijo genera su propia página con links.
	for _, l := range links[:3] {
		child := string(m.render(l[1]))
		if len(child) < 2000 {
			t.Fatalf("hijo %s demasiado pequeño (%d bytes)", l[1], len(child))
		}
		if len(href.FindAllStringSubmatch(child, -1)) < 8 {
			t.Fatalf("hijo %s sin descendencia — el maze termina", l[1])
		}
	}
}

// Variedad: páginas distintas sirven contenido distinto — sin dedup el
// crawler baja la misma página con nombres distintos y el veneno no suma.
func TestMazePagesDiffer(t *testing.T) {
	m := testMaze()
	seen := map[string]bool{}
	for i, p := range []string{
		"/articles/a-b", "/articles/c-d", "/articles/e-f",
		"/articles/g-h", "/articles/i-j",
	} {
		body := string(m.render(p))
		key := body[:1200]
		if seen[key] {
			t.Fatalf("página %d duplica contenido de otra", i)
		}
		seen[key] = true
	}
}

// Estructura HTML: válida y con la apariencia de un artículo editorial.
func TestMazeHTMLStructure(t *testing.T) {
	m := testMaze()
	body := string(m.render("/articles/some-thing"))
	for _, want := range []string{
		"<!DOCTYPE html>", "<html lang=\"en\">", "<title>", "</title>",
		"<h1>", "</h1>", "<article>", "</article>", "<nav>",
		"meta name=\"description\"", "</html>",
		"Further reading",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("falta %s en la página", want)
		}
	}
	// sin fingerprints del edge ni recursos externos
	for _, bad := range []string{
		"proxea", "Proxea", "http://", "https://", "<script",
	} {
		if strings.Contains(body, bad) {
			t.Fatalf("la página delata (%s presente)", bad)
		}
	}
}

// Prefijo: hit/miss con normalización de slashes y case.
func TestMazeHitPrefix(t *testing.T) {
	m := newMaze("articles", "s", 0, 0) // sin slashes → se normalizan
	if !m.hit("/articles/anything") {
		t.Fatal("hit básico falla")
	}
	if !m.hit("/ARTICLES/Caps") {
		t.Fatal("case-insensitive falla")
	}
	if m.hit("/blog/post") {
		t.Fatal("falso positivo fuera del prefijo")
	}
	if m.hit("/articles") {
		// el prefijo desnudo sin slash final no matchea — "/articles/"
		// es la frontera. Documentado: el maze vive bajo el directorio.
		t.Log("prefijo desnudo no matchea (diseño)")
	}
	// default cuando el prefix viene vacío
	m2 := newMaze("", "s", 0, 0)
	if !m2.hit("/maze/x") {
		t.Fatal("prefix default /maze/ no aplica")
	}
}

// serve: status 200, content-type html, body presente, sin Server header.
func TestMazeServe(t *testing.T) {
	m := testMaze()
	rec := httptest.NewRecorder()
	m.serve(rec, "/articles/serve-test")
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	ct := rec.Header().Get("Content-Type")
	if !strings.Contains(ct, "text/html") {
		t.Fatalf("content-type %s", ct)
	}
	if rec.Body.Len() < 2000 {
		t.Fatalf("body chico: %d bytes", rec.Body.Len())
	}
	if rec.Header().Get("Server") != "" {
		t.Fatal("Server header presente — fingerprint")
	}
}

// robots.txt trampa: disallow del prefijo, formato válido.
func TestMazeRobots(t *testing.T) {
	m := testMaze()
	r := string(m.robotsTXT())
	if !strings.Contains(r, "User-agent: *") {
		t.Fatal("sin user-agent")
	}
	if !strings.Contains(r, "Disallow: /articles/") {
		t.Fatal("sin disallow del prefijo")
	}
}

// Universo grande: 200 páginas generadas, ni una colisión de título.
// Si los títulos colisionan mucho el maze parece granja obvia.
func TestMazeTitleDiversity(t *testing.T) {
	m := testMaze()
	titles := map[string]int{}
	titleRe := regexp.MustCompile(`<title>([^<]+)</title>`)
	for i := 0; i < 200; i++ {
		p := "/articles/page-" + strings.Repeat("x", i%17) + string(rune('a'+i%26)) + "-" + strings.Repeat("y", i%11)
		body := string(m.render(p))
		mm := titleRe.FindStringSubmatch(body)
		if len(mm) < 2 {
			t.Fatal("sin título")
		}
		titles[mm[1]]++
	}
	dup := 0
	for _, n := range titles {
		if n > 1 {
			dup++
		}
	}
	// tolerancia: alguna colisión en 200 es estadísticamente fine,
	// pero más del 10% delata el generador.
	if dup > 20 {
		t.Fatalf("%d títulos duplicados en 200 páginas", dup)
	}
}

// Pipeline end-to-end: el maze sirve a través de ServeHTTP con ghost
// activo — la coexistencia es el corazón del diseño (404 para ataques,
// laberinto para crawlers).
func TestMazePipelineServeHTTP(t *testing.T) {
	cfg := ghostCfg("nginx")
	cfg.MazeEnabled = true
	cfg.MazePrefix = "/articles/"
	cfg.MazeSeed = "pipeline-test"
	cfg.MazeRobots = true
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("upstream-ok"))
	}, cfg, nil)

	// 1. hit al maze: 200 con HTML generado — jamás un deny fantasma.
	w := reqIP(e, "10.9.9.1", "GET", "http://edge/articles/amber-harvest", "GPTBot/1.0", nil)
	if w.Code != 200 {
		t.Fatalf("maze path = %d, esperaba 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), "<article>") {
		t.Fatal("maze no sirvió el artículo generado")
	}
	if strings.Contains(w.Body.String(), "nginx") {
		t.Fatal("leak: el deny nginx dentro del maze")
	}

	// 2. robots.txt trampa: interceptado por el edge, nunca upstream.
	w = reqIP(e, "10.9.9.1", "GET", "http://edge/robots.txt", "GPTBot/1.0", nil)
	if w.Code != 200 {
		t.Fatalf("robots = %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Disallow: /articles/") {
		t.Fatalf("robots sin la trampa: %q", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "upstream-ok") {
		t.Fatal("robots llegó al upstream — la trampa no intercepta")
	}

	// 3. paths normales siguen yendo al upstream intactos.
	w = reqIP(e, "10.9.9.2", "GET", "http://edge/api/real", "curl/8", nil)
	if !strings.Contains(w.Body.String(), "upstream-ok") {
		t.Fatalf("path normal no proxied: %q", w.Body.String()[:80])
	}

	// 4. honeypots siguen denegando — el maze no se traga el pipeline.
	w = reqIP(e, "10.9.9.3", "GET", "http://edge/.env", "curl/8", nil)
	if w.Code == 200 {
		t.Fatal("honeypot ya no deniega — regresión del pipeline")
	}
}

// El maze off por defecto: sin la flag, /articles/ es un path cualquiera.
func TestMazeOffByDefault(t *testing.T) {
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("upstream-ok"))
	}, ghostCfg("nginx"), nil)
	w := reqIP(e, "10.9.9.4", "GET", "http://edge/articles/x", "curl/8", nil)
	if strings.Contains(w.Body.String(), "<article>") {
		t.Fatal("maze sirviendo sin estar habilitado")
	}
}
