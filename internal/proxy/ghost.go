// Ghost mode (v1.7): "el proxy que no existe".
//
// El deny JSON ({"status":"denied"}) delata un producto de seguridad:
// un scanner lo ve una vez y sabe que hay WAF, que puede fuzzear
// diferencias entre vías de deny, y que el sitio "vale la pena".
// En ghost mode TODA vía de negación devuelve lo mismo que un nginx
// pelado sin site configurado: la página 404 bit-exacta (o la welcome
// page, o silencio cerrando el socket). El investigador no obtiene
// ni status distintivo, ni body distintivo, ni header distintivo —
// "no existe".
//
// Perfiles (yaml ghost_profile):
//
//	nginx   — 404 + página nginx default + Server: nginx (recomendado)
//	welcome — 200 + página "Welcome to nginx!" (decoy: parece server
//	          recién instalado sin configurar — "aquí no hay nada")
//	dark    — cierra la conexión sin responder (puerto muerto; solo
//	          para paranoicos, puede alertar más que ayudar)
//	(ghost off / perfil desconocido → nginx 404 cuando ghost on)
//
// Uniformidad que se preserva: mismo status, mismos headers, mismo
// body para cualquier deny (method, WAF, rate, honeypot, canary,
// cred-canary, sentinel, reglas). Retry-After se borra — un 404 con
// Retry-After delataría rate-limit. Los errores de upstream NO son
// deny: devuelven la página nginx 502 (un origin caído detrás de
// nginx se ve así — sigue sin delatar el edge).
package proxy

import (
	"bytes"
	"io"
	"math/rand"
	"net/http"
	"strconv"
	"time"

	"github.com/proxea/proxea/internal/tarpit"
)

// Perfiles ghost (yaml ghost_profile; desconocido → nginx).
const (
	GhostNginx   = "nginx"
	GhostWelcome = "welcome"
	GhostDark    = "dark"
)

// Páginas bit-exact de nginx con server_tokens off (prod típico).
// 404/502: estructura fija <title><h1><hr><center>nginx — mismo cuerpo
// que sirve un nginx pelado.
var nginx404 = []byte("<html>\r\n" +
	"<head><title>404 Not Found</title></head>\r\n" +
	"<body>\r\n" +
	"<center><h1>404 Not Found</h1></center>\r\n" +
	"<hr><center>nginx</center>\r\n" +
	"</body>\r\n" +
	"</html>\r\n")

var nginx502 = []byte("<html>\r\n" +
	"<head><title>502 Bad Gateway</title></head>\r\n" +
	"<body>\r\n" +
	"<center><h1>502 Bad Gateway</h1></center>\r\n" +
	"<hr><center>nginx</center>\r\n" +
	"</body>\r\n" +
	"</html>\r\n")

// Página index.html default del paquete nginx (decoy welcome).
var nginxWelcome = []byte(`<!DOCTYPE html>
<html>
<head>
<title>Welcome to nginx!</title>
<style>
html { color-scheme: light dark; }
body { width: 35em; margin: 0 auto;
font-family: Tahoma, Verdana, Arial, sans-serif; }
</style>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and
working. Further configuration is required.</p>

<p>For online documentation and support please refer to
<a href="http://nginx.org/">nginx.org</a>.<br/>
Commercial support is available at
<a href="http://nginx.com/">nginx.com</a>.</p>

<p><em>Thank you for using nginx.</em></p>
</body>
</html>
`)

// writeGhost sirve la página nginx del status dado. Mismo set de
// headers que un nginx real: Content-Type text/html, Server: nginx.
// Go añade Content-Length solo al terminar el handler.
func writeGhost(w http.ResponseWriter, status int) {
	body := nginx404
	if status == http.StatusBadGateway {
		body = nginx502
	}
	writeGhostBody(w, status, body)
}

func writeGhostBody(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "text/html")
	w.Header().Set("Server", "nginx")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// Rewrite404Decide: la condición de convergencia upstream-404 en una
// sola fuente — la usa el edge para sus reverse proxies y main para
// compilar vhosts (estáticos, del pull y del cache). Solo el perfil
// nginx miente así sobre el backend: welcome/dark tienen otra historia
// y reescribirles los 404 rompería apps sin ganar nada.
func Rewrite404Decide(ghost bool, profile string, passUpstream404 bool) bool {
	return ghost && !passUpstream404 &&
		profile != GhostWelcome && profile != GhostDark
}

// convergeUpstream404 reescribe un 404 QUE VIENE DEL BACKEND a la
// página nginx byte-exacta. Sin esto el cuerpo del framework del
// origin (el JSON {"detail":"Not Found"} de FastAPI, el HTML de
// Django/Rails…) delata el stack por más que se scrubeen headers, y
// peor: el investigador distingue "denegado por el edge" de "el path
// no existe en la app" — el oráculo que ghost existe para borrar.
// Se descarta el body original y TODOS los headers del upstream: el
// set final es exactamente el de un deny (CT, Server, Content-Length),
// nada que varíe según qué produjo el 404.
func convergeUpstream404(resp *http.Response) {
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(nginx404))
	resp.ContentLength = int64(len(nginx404))
	resp.Header = http.Header{
		"Content-Type":   []string{"text/html"},
		"Server":         []string{"nginx"},
		"Content-Length": []string{strconv.Itoa(len(nginx404))},
	}
}

// upstreamErrWriter: ErrorHandler de los reverse proxies. Origin
// caído = 502 página nginx en ghost mode (es lo que devolvería un
// nginx real con upstream muerto); legacy → deny JSON.
func upstreamErrWriter(ghost bool) func(http.ResponseWriter) {
	if ghost {
		return func(w http.ResponseWriter) {
			writeGhost(w, http.StatusBadGateway)
		}
	}
	return writeDeny
}

// serveTarpit: el castigo temporal es el mismo; la piel cambia con
// ghost — nginx 404 colgando en vez del JSON deny que delata al edge.
func (e *Edge) serveTarpit(w http.ResponseWriter) {
	if e.ghost {
		tarpit.ServeGhost(w, e.tarpitS, nginx404)
		return
	}
	tarpit.Serve(w, e.tarpitS)
}

// deny centraliza TODA negación del pipeline. Ghost off → JSON legacy.
// Ghost on → respuesta indistinguible de un nginx sin site: 404 page
// (default), welcome decoy (200) o socket cerrado (dark). El jitter
// opcional añade latencia variable para que el timing de un deny no
// sea distinguible del de una respuesta de origin.
func (e *Edge) deny(w http.ResponseWriter) {
	if !e.ghost {
		writeDeny(w)
		return
	}
	if e.ghostJitter > 0 {
		j := e.ghostJitter / 2
		time.Sleep(j + time.Duration(rand.Int63n(int64(j)+1)))
	}
	// uniformidad dura: ningún header puede delatar la vía de deny
	// (Retry-After en un "404" = rate limit descubierto).
	w.Header().Del("Retry-After")
	switch e.ghostProfile {
	case GhostDark:
		if conn, rw, err := http.NewResponseController(w).Hijack(); err == nil {
			_ = rw.Flush()
			_ = conn.Close()
			return
		}
		writeGhost(w, http.StatusNotFound) // sin hijack → 404
	case GhostWelcome:
		writeGhostBody(w, http.StatusOK, nginxWelcome)
	default: // nginx y cualquier valor desconocido
		writeGhost(w, http.StatusNotFound)
	}
}
