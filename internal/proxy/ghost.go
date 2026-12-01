// Ghost mode (v1.7): "el proxy que no existe".
//
// El deny JSON ({"status":"denied"}) delata un producto de seguridad:
// un scanner lo ve una vez y sabe que hay WAF, que puede fuzzear
// diferencias entre vÃ­as de deny, y que el sitio "vale la pena".
// En ghost mode TODA vÃ­a de negaciÃ³n devuelve lo mismo que un nginx
// pelado sin site configurado: la pÃ¡gina 404 bit-exacta (o la welcome
// page, o silencio cerrando el socket). El investigador no obtiene
// ni status distintivo, ni body distintivo, ni header distintivo â€”
// "no existe".
//
// Perfiles (yaml ghost_profile):
//   nginx   â€” 404 + pÃ¡gina nginx default + Server: nginx (recomendado)
//   welcome â€” 200 + pÃ¡gina "Welcome to nginx!" (decoy: parece server
//             reciÃ©n instalado sin configurar â€” "aquÃ­ no hay nada")
//   dark    â€” cierra la conexiÃ³n sin responder (puerto muerto; solo
//             para paranoicos, puede alertar mÃ¡s que ayudar)
//   (ghost off / perfil desconocido â†’ nginx 404 cuando ghost on)
//
// Uniformidad que se preserva: mismo status, mismos headers, mismo
// body para cualquier deny (method, WAF, rate, honeypot, canary,
// cred-canary, sentinel, reglas). Retry-After se borra â€” un 404 con
// Retry-After delatarÃ­a rate-limit. Los errores de upstream NO son
// deny: devuelven la pÃ¡gina nginx 502 (un origin caÃ­do detrÃ¡s de
// nginx se ve asÃ­ â€” sigue sin delatar el edge).
package proxy

import (
	"math/rand"
	"net/http"
	"time"

	"github.com/proxea/proxea/internal/tarpit"
)

// Perfiles ghost (yaml ghost_profile; desconocido â†’ nginx).
const (
	GhostNginx   = "nginx"
	GhostWelcome = "welcome"
	GhostDark    = "dark"
)

// PÃ¡ginas bit-exact de nginx con server_tokens off (prod tÃ­pico).
// 404/502: estructura fija <title><h1><hr><center>nginx â€” mismo cuerpo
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

// PÃ¡gina index.html default del paquete nginx (decoy welcome).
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

// writeGhost sirve la pÃ¡gina nginx del status dado. Mismo set de
// headers que un nginx real: Content-Type text/html, Server: nginx.
// Go aÃ±ade Content-Length solo al terminar el handler.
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

// upstreamErrWriter: ErrorHandler de los reverse proxies. Origin
// caÃ­do = 502 pÃ¡gina nginx en ghost mode (es lo que devolverÃ­a un
// nginx real con upstream muerto); legacy â†’ deny JSON.
func upstreamErrWriter(ghost bool) func(http.ResponseWriter) {
	if ghost {
		return func(w http.ResponseWriter) {
			writeGhost(w, http.StatusBadGateway)
		}
	}
	return writeDeny
}

// serveTarpit: el castigo temporal es el mismo; la piel cambia con
// ghost â€” nginx 404 colgando en vez del JSON deny que delata al edge.
func (e *Edge) serveTarpit(w http.ResponseWriter) {
	if e.ghost {
		tarpit.ServeGhost(w, e.tarpitS, nginx404)
		return
	}
	tarpit.Serve(w, e.tarpitS)
}

// deny centraliza TODA negaciÃ³n del pipeline. Ghost off â†’ JSON legacy.
// Ghost on â†’ respuesta indistinguible de un nginx sin site: 404 page
// (default), welcome decoy (200) o socket cerrado (dark). El jitter
// opcional aÃ±ade latencia variable para que el timing de un deny no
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
	// uniformidad dura: ningÃºn header puede delatar la vÃ­a de deny
	// (Retry-After en un "404" = rate limit descubierto).
	w.Header().Del("Retry-After")
	switch e.ghostProfile {
	case GhostDark:
		if conn, rw, err := http.NewResponseController(w).Hijack(); err == nil {
			_ = rw.Flush()
			_ = conn.Close()
			return
		}
		writeGhost(w, http.StatusNotFound) // sin hijack â†’ 404
	case GhostWelcome:
		writeGhostBody(w, http.StatusOK, nginxWelcome)
	default: // nginx y cualquier valor desconocido
		writeGhost(w, http.StatusNotFound)
	}
}
