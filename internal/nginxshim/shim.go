// shim — el filtro bidireccional de conexión. Wrap de net.Listener:
// cada conn aceptada se envuelve en shimConn, que:
//
//	inbound:  en el primer Read escanea request-line+headers con las
//	          reglas medidas de nginx. Violación → página de error nginx
//	          byte-exacta escrita directo al wire y close — Go jamás ve
//	          la request. Válida → los bytes escaneados se re-inyectan y
//	          la conn sigue transparente.
//	outbound: el handler puede marcar la respuesta siguiente con un
//	          bloque de headers de reemplazo (las denies ghost): el shim
//	          descarta el bloque que Go genera y escribe el canónico
//	          nginx. Para requests HTTP/0.9 strip de los headers — solo
//	          body, como nginx.
//
// Fail-open: cualquier error interno de parseo desactiva el shim para
// esa conn y todo fluye crudo — jamás se rompe tráfico por convergencia.
package nginxshim

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// Rewriter es la interfaz que el handler usa para marcar la respuesta
// siguiente. Se obtiene del contexto del request (ConnContext).
type Rewriter interface {
	// SetNextResponseHeaders sustituye el bloque de headers (status
	// line incluida, terminada en \r\n\r\n) de la respuesta que está a
	// punto de escribirse en esta conn por el bloque dado.
	SetNextResponseHeaders(hdr []byte)
}

// Listener envuelve net.Listener aplicando el shim a cada conn.
type Listener struct {
	net.Listener
}

// Wrap devuelve el listener con shim. Nil-safe.
func Wrap(l net.Listener) net.Listener {
	if l == nil {
		return nil
	}
	return &Listener{l}
}

func (l *Listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return newShimConn(c), nil
}

type shimState int

const (
	stInitial  shimState = iota // aún no se escanea la primera request
	stPassed                    // scan ok — transparente
	stDisabled                  // fail-open — transparente crudo
)

type shimConn struct {
	net.Conn

	mu    sync.Mutex
	state shimState
	inBuf bytes.Buffer // bytes escaneados pendientes de entregar a Go

	// outbound
	connClose     bool   // la conn cierra tras esta respuesta (wire truth)
	rewriteNext   []byte // bloque de reemplazo pendiente (nil = ninguno)
	strip09       bool   // próxima respuesta sale solo con body
	wBuf          bytes.Buffer
	wMode         wmode
	wRewriteBlock []byte // bloque canónico a escribir en la sustitución
}

type wmode int

const (
	wmPass wmode = iota
	wmRewrite
	wmStrip
)

func newShimConn(c net.Conn) *shimConn {
	return &shimConn{Conn: c, state: stInitial}
}

// SetNextResponseHeaders implementa Rewriter — lo llama el handler de
// ghost antes de escribir la deny. El bloque incluye status line y
// termina en \r\n\r\n.
func (c *shimConn) SetNextResponseHeaders(hdr []byte) {
	c.mu.Lock()
	c.rewriteNext = append([]byte(nil), hdr...)
	c.mu.Unlock()
}

// --- lado inbound ---

func (c *shimConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if c.state == stInitial {
		if err := c.scanLocked(); err != nil {
			c.mu.Unlock()
			return 0, err
		}
	}
	c.mu.Unlock()

	// drenar replay buffer primero
	if c.inBuf.Len() > 0 {
		return c.inBuf.Read(p)
	}
	return c.Conn.Read(p)
}

// scanLocked acumula bytes hasta el fin del bloque de headers y aplica
// las reglas nginx. Solo se llama una vez por conn (la primera request
// — requests subsiguientes en keepalive las parsea Go; residual
// documentado). Devuelve error solo si la conn debe morir.
func (c *shimConn) scanLocked() error {
	var raw []byte
	tmp := make([]byte, 4096)
	for {
		n, err := c.Conn.Read(tmp)
		if n > 0 {
			raw = append(raw, tmp[:n]...)
		}
		// HTTP/2 sobre TLS: los bytes descifrados son frames binarios,
		// no HTTP/1 — no hay header order ni status line textual que
		// converger (HPACK los borra). Pass-through permanente.
		if tc, ok := c.Conn.(*tls.Conn); ok {
			if tc.ConnectionState().NegotiatedProtocol == "h2" {
				c.state = stPassed
				c.inBuf.Write(raw)
				return nil
			}
		}
		if err != nil {
			// conn muerta antes de completar headers — nada que
			// converger: Go habría visto lo mismo. Fail-open crudo.
			c.state = stDisabled
			c.inBuf.Write(raw)
			if len(raw) == 0 {
				return err
			}
			// entregar lo leído y que Go decida — mejor que cortar.
			c.state = stPassed
			return nil
		}
		end := headerEnd(raw)
		if end < 0 {
			// sin terminador y ya acumulamos más de lo que los 4
			// large buffers de nginx admiten: jamás será válido.
			// (el check es sobre el bloque, no el raw — un body
			// grande tras headers cortos no cuenta, medido nginx)
			if len(raw) > maxBlock {
				c.state = stDisabled
				c.writeErrAndDie("400 Bad Request", page400Hdr)
				return io.ErrUnexpectedEOF
			}
			continue
		}
		// bloque completo pero excede los 32k de buffers nginx.
		if end+4 > maxBlock {
			c.state = stDisabled
			c.writeErrAndDie("400 Bad Request", page400Hdr)
			return io.ErrUnexpectedEOF
		}
		// bloque válido: [0:end] sin el terminador de 4 bytes.
		return c.evaluate(raw, end)
	}
}

// headerEnd devuelve el índice del final del bloque de headers (sin
// contar el \r\n\r\n / \n\n terminador) o -1 si aún no termina.
func headerEnd(b []byte) int {
	if i := bytes.Index(b, []byte("\r\n\r\n")); i >= 0 {
		return i
	}
	// nginx tolera LF suelto — el terminador puede ser \n\n.
	if i := bytes.Index(b, []byte("\n\n")); i >= 0 {
		return i
	}
	return -1
}

// evaluate aplica el motor de reglas y deja la conn en estado pasado
// (o muerta tras error de protocolo).
func (c *shimConn) evaluate(raw []byte, end int) error {
	sc := scanRequest(raw[:end])
	switch sc.verdict {
	case v400:
		c.state = stDisabled
		c.writeErrAndDie("400 Bad Request", page400)
		return io.ErrUnexpectedEOF
	case v400Hdr:
		c.state = stDisabled
		c.writeErrAndDie("400 Bad Request", page400Hdr)
		return io.ErrUnexpectedEOF
	case v414:
		c.state = stDisabled
		c.writeErrAndDie("414 Request-URI Too Large", page414)
		return io.ErrUnexpectedEOF
	case v505:
		c.state = stDisabled
		c.writeErrAndDie("505 HTTP Version Not Supported", page505)
		return io.ErrUnexpectedEOF
	}

	// válida: re-inyectar todos los bytes leídos para que Go parsee.
	c.connClose = connCloseFromWire(raw[:end])
	if sc.http09 {
		// nginx sirve 0.9 con body-only. Go no parsea 0.9 — se parcha
		// la request line añadiendo " HTTP/1.0" y la respuesta sale sin
		// headers (strip en el lado outbound). Semántica 1.0: la conn
		// se cierra tras la respuesta — igual que nginx en 0.9.
		raw = patch09(raw)
		c.strip09 = true
	}
	// sanitizado de gramática nginx: dos tolerancias de nginx que el
	// parser de Go no tiene. Sin esto Go rechaza en SU formato (400
	// minúsculo sin Server) lo que nginx procesa normal — el fingerprint
	// exacto que el shim existe para borrar.
	raw = sanitizeNginxGrammar(raw, end)
	c.inBuf.Write(raw)
	c.state = stPassed
	return nil
}

// sanitizeNginxGrammar reescribe el bloque [0:end] con las tolerancias
// medidas de nginx:
//
//   - request line con espacios extra entre tokens → colapsados a uno
//     (nginx: "GET  /x  HTTP/1.1" es válida; Go la rechaza)
//   - header lines sin dos puntos → eliminadas (nginx las ignora por
//     completo y procesa la request; Go rechaza el bloque entero)
//
// Los bytes tras el terminador (body, pipelining) no se tocan.
func sanitizeNginxGrammar(raw []byte, end int) []byte {
	block := raw[:end]
	rest := raw[end:]
	nl := bytes.IndexByte(block, byte(10))
	if nl < 0 {
		return raw
	}
	// request line: colapsar runs de espacios
	reqLine := block[:nl]
	var out bytes.Buffer
	fields := bytes.Fields(reqLine)
	if len(fields) >= 2 {
		out.Write(bytes.Join(fields, []byte(" ")))
	} else {
		out.Write(reqLine)
	}
	// headers: conservar solo líneas con ':'
	for _, line := range bytes.Split(block[nl+1:], []byte{byte(10)}) {
		line = bytes.TrimRight(line, string(byte(13)))
		if len(line) == 0 {
			continue
		}
		if bytes.IndexByte(line, byte(58)) < 0 {
			continue // nginx la ignora — eliminada del re-inject
		}
		out.WriteByte(byte(13))
		out.WriteByte(byte(10))
		out.Write(line)
	}
	out.Write(rest)
	return out.Bytes()
}

// patch09 inserta " HTTP/1.0" antes del primer fin de línea — la
// request 0.9 se vuelve parseable por Go como 1.0.
func patch09(raw []byte) []byte {
	i := bytes.IndexByte(raw, '\n')
	if i < 0 {
		return raw
	}
	line := bytes.TrimSuffix(raw[:i], []byte("\r"))
	out := make([]byte, 0, len(raw)+9)
	out = append(out, line...)
	out = append(out, []byte(" HTTP/1.0")...)
	out = append(out, raw[i:]...)
	return out
}

// patchConnToken sustituye el valor de la línea Connection del bloque
// canónico por el que corresponde a la verdad del wire.
func patchConnToken(block []byte, closeConn bool) []byte {
	want := []byte("keep-alive")
	if closeConn {
		want = []byte("close")
	}
	crlf := []byte{13, 10}
	lines := bytes.Split(block, crlf)
	for i, line := range lines {
		if len(line) > 11 && bytes.EqualFold(line[:11], []byte("Connection:")) {
			lines[i] = append([]byte("Connection: "), want...)
			return bytes.Join(lines, crlf)
		}
	}
	return block
}

// connCloseFromWire deriva la semántica de cierre de la conn desde
// los bytes crudos — el shim es la autoridad: el handler no puede
// saberlo (ReverseProxy resetea Close en la copia outbound y el
// header Connection ni siquiera llega al upstream). Reglas nginx:
// HTTP/1.1+ keep-alive salvo "Connection: close"; HTTP/1.0 close
// salvo "Connection: keep-alive".
func connCloseFromWire(block []byte) bool {
	nl := bytes.IndexByte(block, byte(10))
	if nl < 0 {
		return true
	}
	http10 := bytes.Contains(block[:nl], []byte("HTTP/1.0"))
	connHdr := ""
	for _, line := range bytes.Split(block[nl+1:], []byte{byte(10)}) {
		line = bytes.TrimRight(line, string(byte(13)))
		if len(line) == 0 {
			break
		}
		if bytes.IndexByte(line, byte(58)) > 0 {
			kv := bytes.SplitN(line, []byte(":"), 2)
			if bytes.EqualFold(bytes.TrimSpace(kv[0]), []byte("connection")) {
				connHdr = strings.ToLower(string(bytes.TrimSpace(kv[1])))
			}
		}
	}
	if http10 {
		return connHdr != "keep-alive"
	}
	return connHdr == "close"
}
func (c *shimConn) writeErrAndDie(status string, page []byte) {
	body := errBytes(status, page, time.Now())
	_, _ = c.Conn.Write(body)
	_ = c.Conn.Close()
}

// --- lado outbound ---

func (c *shimConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	// ¿hay transformación pendiente? strip09 gana al rewrite: en 0.9
	// nginx no emite headers de ningún tipo — el bloque canónico se
	// descarta y solo fluye el body.
	if c.strip09 && c.wMode == wmPass {
		c.wMode = wmStrip
		c.strip09 = false
		c.rewriteNext = nil
	} else if len(c.rewriteNext) > 0 && c.wMode == wmPass {
		c.wMode = wmRewrite
		c.rewriteNext = append([]byte(nil), c.rewriteNext...)
		// consumir la marca — una sola respuesta
		mark := c.rewriteNext
		c.rewriteNext = nil
		c.wRewriteBlock = mark
	}
	mode := c.wMode
	c.mu.Unlock()

	switch mode {
	case wmRewrite:
		return c.writeRewrite(p)
	case wmStrip:
		return c.writeStrip(p)
	}
	return c.Conn.Write(p)
}

// writeRewrite buffera hasta completar el bloque de headers y lo
// sustituye por el canónico nginx; el resto fluye transparente.
func (c *shimConn) writeRewrite(p []byte) (int, error) {
	c.mu.Lock()
	c.wBuf.Write(p)
	// ¿tenemos el bloque completo?
	idx := bytes.Index(c.wBuf.Bytes(), []byte("\r\n\r\n"))
	if idx < 0 {
		// protección: si el buffer crece sin terminador algo va mal —
		// fail-open crudo.
		if c.wBuf.Len() > maxBlock {
			raw := c.wBuf.Bytes()
			c.wBuf.Reset()
			c.wMode = wmPass
			c.mu.Unlock()
			return c.Conn.Write(raw)
		}
		c.mu.Unlock()
		return len(p), nil
	}
	repl := append([]byte(nil), c.wRewriteBlock...)
	rest := append([]byte(nil), c.wBuf.Bytes()[idx+4:]...)
	close_conn := c.connClose
	c.wBuf.Reset()
	c.wMode = wmPass
	c.wRewriteBlock = nil
	c.mu.Unlock()

	// el token Connection lo corrige el shim con la verdad del wire —
	// el handler escribió su mejor guess pero no puede saberlo.
	repl = patchConnToken(repl, close_conn)

	out := append(repl, rest...)
	if _, err := c.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

// writeStrip buffera hasta el fin del bloque de headers y lo descarta:
// la respuesta 0.9 sale solo con body, byte a byte como nginx.
func (c *shimConn) writeStrip(p []byte) (int, error) {
	c.mu.Lock()
	c.wBuf.Write(p)
	idx := bytes.Index(c.wBuf.Bytes(), []byte("\r\n\r\n"))
	if idx < 0 {
		if c.wBuf.Len() > maxBlock {
			raw := c.wBuf.Bytes()
			c.wBuf.Reset()
			c.wMode = wmPass
			c.mu.Unlock()
			return c.Conn.Write(raw)
		}
		c.mu.Unlock()
		return len(p), nil
	}
	rest := append([]byte(nil), c.wBuf.Bytes()[idx+4:]...)
	c.wBuf.Reset()
	c.wMode = wmPass
	c.mu.Unlock()
	if len(rest) == 0 {
		return len(p), nil
	}
	if _, err := c.Conn.Write(rest); err != nil {
		return 0, err
	}
	return len(p), nil
}
