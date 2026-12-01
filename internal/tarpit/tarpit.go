// Package tarpit absorbe bots: respuesta 403 lenta + cuerpo inflado.
// Solo el cliente abusivo paga el costo — nunca se refleja tráfico.
package tarpit

import (
	"bytes"
	"log"
	"net/http"
	"time"
)

var (
	payload = []byte("{\"status\":\"denied\",\"message\":\"No autorizado.\"}\n")
	junk    = bytes.Repeat([]byte("#"), 4096)
)

// Serve escribe la respuesta tarpit durante secs segundos.
// Si el cliente corta antes, salimos al primer error de write.
func Serve(w http.ResponseWriter, secs float64) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Connection", "close")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	serve(w, secs, payload)
}

// ServeGhost: misma trampa de tiempo pero con piel de nginx 404 —
// el atacante sigue pagando los segundos de junk sin ver el JSON
// deny que delata al edge (ghost mode). La página la pasa el caller
// (este paquete no puede importar proxy: ciclo).
func ServeGhost(w http.ResponseWriter, secs float64, page []byte) {
	w.Header().Set("Content-Type", "text/html")
	w.Header().Set("Server", "nginx")
	w.Header().Set("Connection", "close")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNotFound)
	serve(w, secs, page)
}

func serve(w http.ResponseWriter, secs float64, page []byte) {
	flusher, _ := w.(http.Flusher)
	deadline := time.Now().Add(time.Duration(secs * float64(time.Second)))
	for time.Now().Before(deadline) {
		if _, err := w.Write(page); err != nil {
			return
		}
		if _, err := w.Write(junk); err != nil {
			return
		}
		if flusher != nil {
			flusher.Flush()
		}
		select {
		case <-time.After(250 * time.Millisecond):
		case <-reqDone(w):
			return
		}
	}
	log.Printf("tarpit served %.1fs", secs)
}

// reqDone es un hook para cerrar temprano; en stdlib no hay acceso
// directo al ctx desde ResponseWriter — se sobreescribe en tests/proxy
// vía SetDoneChannel si se quiere cancelar por ctx real.
var doneCh chan struct{}

func SetDoneChannel(ch chan struct{}) { doneCh = ch }

func reqDone(http.ResponseWriter) <-chan struct{} { return doneCh }
