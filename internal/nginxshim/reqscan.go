// reqscan — el motor de reglas de parseo de nginx. Cada regla está
// medida contra nginx/1.29.3 real (probe matrix en docs internos):
// lo que nginx rechaza, el shim rechaza con la misma página; lo que
// nginx acepta, pasa intacto al pipeline.
package nginxshim

import (
	"bytes"
	"strings"
)

// Límites medidos de nginx con large_client_header_buffers 4 8k
// (default): una línea (request o header) cabe en UN buffer de 8192
// incluyendo CRLF; el bloque completo en cuatro.
const (
	maxLine  = 8192
	maxBlock = 4 * 8192
)

type verdict int

const (
	vPass   verdict = iota // request válida — pasa al pipeline
	v400                   // Bad Request genérico
	v400Hdr                // header/cookie demasiado grande
	v414                   // request line demasiado larga
	v505                   // versión HTTP no soportada
)

// scan resultado del parseo del bloque de headers crudo.
type scan struct {
	verdict verdict
	http09  bool // request sin versión — nginx sirve body-only
	method  string
	version string // "HTTP/1.1" etc; "" en 0.9
}

// validMethod: nginx acepta solo [A-Z], '-' y '_' en el token de método
// (medido: X2 → 400, M-SEARCH y X_Y ok, cualquier minúscula → 400).
func validMethod(m string) bool {
	if m == "" {
		return false
	}
	for i := 0; i < len(m); i++ {
		c := m[i]
		if c >= 'A' && c <= 'Z' || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

// validVersion: HTTP/1.x con x dígito(s) es válido para nginx (medido:
// HTTP/1.2 → 404 normal). Otro HTTP/x.y → 505. Cualquier otra forma es
// inválida a nivel de estructura → 400.
func versionClass(v string) (ok bool, unsup bool) {
	if !strings.HasPrefix(v, "HTTP/") {
		return false, false
	}
	rest := v[len("HTTP/"):]
	// versión numérica: dígitos con un punto opcional seguido de dígitos.
	// "HTTP/2" sin minor cuenta como versión no soportada, no malformada
	// (medido: nginx → 505 igual que HTTP/2.0 y HTTP/9.9).
	major := rest
	minor := ""
	if dot := strings.IndexByte(rest, '.'); dot >= 0 {
		major, minor = rest[:dot], rest[dot+1:]
		if minor == "" || strings.IndexByte(minor, '.') >= 0 {
			return false, false
		}
	}
	if major == "" {
		return false, false
	}
	nums := major + minor
	for i := 0; i < len(nums); i++ {
		if nums[i] < '0' || nums[i] > '9' {
			return false, false
		}
	}
	if major != "1" {
		return false, true // HTTP/2, HTTP/9.9 → 505
	}
	return true, false
}

// scanRequest evalúa el bloque de request-line + headers crudo (sin el
// terminador final). Devuelve el veredicto nginx y metadatos de la
// request para las decisiones del shim.
func scanRequest(block []byte) scan {
	// primera línea: request line. nginx tolera LF suelto (medido), así
	// que el split usa \n y recorta \r.
	nl := bytes.IndexByte(block, '\n')
	var line, rest []byte
	if nl < 0 {
		line = block
	} else {
		line = block[:nl]
		rest = block[nl+1:]
	}
	line = bytes.TrimSuffix(line, []byte("\r"))

	// límite medido: la request line cabe en un buffer de 8192 CON el
	// CRLF — 8192 exactos pasa, 8193 → 414.
	if !reqLineOK(len(line) + 2) {
		return scan{verdict: v414}
	}

	// tab en la request line → 400 (medido)
	if bytes.IndexByte(line, '\t') >= 0 {
		return scan{verdict: v400}
	}

	// estructura: METHOD SP+ URI SP+ VERSION — nginx tolera espacios
	// múltiples (medido: "GET  /x  HTTP/1.1" → 404). Nada puede ir tras
	// la versión (medido). Sin versión → HTTP/0.9.
	fields := splitSpaces(string(line))
	switch len(fields) {
	case 2:
		// GET /path — HTTP/0.9: nginx lo sirve body-only. El método
		// sigue teniendo que ser token válido.
		if !validMethod(fields[0]) {
			return scan{verdict: v400}
		}
		if !validURI(fields[1]) {
			return scan{verdict: v400}
		}
		return scan{verdict: vPass, http09: true, method: fields[0]}
	case 3:
		// sigue abajo
	default:
		return scan{verdict: v400}
	}

	method, uri, version := fields[0], fields[1], fields[2]
	if !validMethod(method) {
		return scan{verdict: v400}
	}
	if !validURI(uri) {
		return scan{verdict: v400}
	}
	ok, unsup := versionClass(version)
	if unsup {
		return scan{verdict: v505}
	}
	if !ok {
		return scan{verdict: v400}
	}

	// headers: Host exactamente uno y no vacío en HTTP/1.1+ (medido:
	// ausente, vacío o duplicado → 400). HTTP/1.0 no lo exige. Espacio
	// antes del colon → 400. Líneas sin colon se ignoran (medido).
	requireHost := version != "HTTP/1.0"
	if v := scanHeaders(rest, requireHost); v != vPass {
		return scan{verdict: v}
	}
	return scan{verdict: vPass, method: method, version: version}
}

// validURI: empieza con / o es absolute-form con esquema. nginx 400a
// "foo" y "*" incluso en OPTIONS (medido), acepta absolute URIs, y
// rechaza %00 percent-encoded (medido) además de controles crudos.
func validURI(u string) bool {
	if u == "" {
		return false
	}
	if u[0] != '/' && !strings.Contains(u, "://") {
		return false
	}
	for i := 0; i < len(u); i++ {
		if u[i] < 0x20 || u[i] == 0x7f {
			return false
		}
	}
	if strings.Contains(strings.ToLower(u), "%00") {
		return false
	}
	return true
}

// scanHeaders evalúa las líneas de header crudas según las reglas
// medidas. rest es todo lo posterior a la primera LF de la request
// line, sin el terminador final del bloque. requireHost es true en
// HTTP/1.1+ — ausente o duplicado → 400; en 1.0 el Host es opcional.
func scanHeaders(rest []byte, requireHost bool) verdict {
	hosts := 0
	for len(rest) > 0 {
		nl := bytes.IndexByte(rest, '\n')
		var line []byte
		if nl < 0 {
			line = rest
			rest = nil
		} else {
			line = rest[:nl]
			rest = rest[nl+1:]
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) == 0 {
			continue // líneas vacías internas — leniencia
		}
		// límite medido por línea de header — mismo buffer 8192.
		if !reqLineOK(len(line) + 2) {
			return v400Hdr
		}
		colon := bytes.IndexByte(line, ':')
		if colon < 0 {
			continue // sin colon: nginx la ignora (medido)
		}
		name := line[:colon]
		// espacio/tab antes del colon → 400 (medido)
		if len(name) > 0 && (name[len(name)-1] == ' ' || name[len(name)-1] == '\t') {
			return v400
		}
		if len(name) == 0 {
			return v400
		}
		if bytes.EqualFold(name, []byte("host")) {
			hosts++
			val := bytes.TrimSpace(line[colon+1:])
			if len(val) == 0 {
				return v400 // Host vacío (medido)
			}
		}
	}
	if hosts > 1 {
		return v400 // duplicado (medido)
	}
	if requireHost && hosts == 0 {
		return v400 // ausente en HTTP/1.1 (medido)
	}
	return vPass
}

// reqLineOK implementa el límite medido: la línea (con su CRLF) cabe
// en un buffer nginx de 8192 bytes. 8192 exactos pasa, 8193 no.
func reqLineOK(withCRLF int) bool { return withCRLF <= maxLine }

// splitSpaces trocea por espacios colapsando repetidos — la leniencia
// de nginx con "GET  /x  HTTP/1.1" (medido: acepta).
func splitSpaces(s string) []string {
	var out []string
	cur := ""
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			if cur != "" {
				out = append(out, cur)
				cur = ""
			}
			continue
		}
		cur += string(s[i])
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}
