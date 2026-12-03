// Package nginxshim implementa la convergencia de protocolo de ghost
// mode: un filtro bidireccional a nivel de conexión que hace el edge
// byte-indistinguible de un nginx pelado incluso en la capa que Go
// net/http jamás deja tocar.
//
// Capa inbound — reglas de parseo de nginx medidas contra un nginx
// real (1.29.3, server_tokens off):
//
//   - request line ≤ 8192 bytes con CRLF; más largo → 414
//   - cada header line ≤ 8192; bloque total ≤ 32768; más → 400
//   - método: solo [A-Z_-]; minúsculas/dígitos/otro → 400
//   - versión: HTTP/1.x válida; otro HTTP/x.y → 505; sin versión → 0.9
//   - Host exactamente uno y no vacío en HTTP/1.1 → si no, 400
//   - URI debe empezar con / o ser absolute-form; %00 → 400
//   - múltiples espacios OK; tabs no; basura tras la versión → 400
//
// Capa outbound — el handler marca las respuestas ghost y el shim
// sustituye el bloque de headers de Go por el bloque nginx canónico
// (orden Server, Date, Content-Type, Content-Length, Connection).
// Para HTTP/0.9 la respuesta sale solo con el body, como nginx.
//
// Fail-open ante cualquier anomalía de parseo interno: el shim se
// desactiva para esa conexión y deja pasar todo crudo — jamás rompe
// tráfico legítimo por convergencia cosmética.
package nginxshim

import (
	"fmt"
	"time"
)

// Páginas de error byte-exactas de nginx con server_tokens off —
// verificadas contra nginx/1.29.3 real. Todas comparten la plantilla:
//
//	<html>\r\n<head><title>{t}</title></head>\r\n<body>\r\n
//	<center><h1>{h}</h1></center>\r\n[{extra}]<hr><center>nginx</center>\r\n
//	</body>\r\n</html>\r\n
func errPage(title, h1, extra string) []byte {
	s := "<html>\r\n<head><title>" + title + "</title></head>\r\n" +
		"<body>\r\n<center><h1>" + h1 + "</h1></center>\r\n"
	if extra != "" {
		s += "<center>" + extra + "</center>\r\n"
	}
	s += "<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
	return []byte(s)
}

var (
	page400    = errPage("400 Bad Request", "400 Bad Request", "")
	page400Hdr = errPage("400 Request Header Or Cookie Too Large", "400 Bad Request", "Request Header Or Cookie Too Large")
	page414    = errPage("414 Request-URI Too Large", "414 Request-URI Too Large", "")
	page505    = errPage("505 HTTP Version Not Supported", "505 HTTP Version Not Supported", "")
	page404    = errPage("404 Not Found", "404 Not Found", "")
)

// writeErrPage escribe la respuesta de error byte-exacta de nginx en la
// conexión cruda: status line HTTP/1.1, headers en el orden de nginx
// (Server, Date, Content-Type, Content-Length, Connection: close — los
// errores de protocolo siempre cierran) y la página.
func writeErrPage(conn interface{ Write([]byte) (int, error) }, status string, body []byte) {
	h := "HTTP/1.1 " + status + "\r\n" +
		"Server: nginx\r\n" +
		"Date: " + time.Now().UTC().Format(time.RFC1123)[:len(time.RFC1123)-3] + "GMT\r\n" +
		"Content-Type: text/html\r\n" +
		fmt.Sprintf("Content-Length: %d\r\n", len(body)) +
		"Connection: close\r\n\r\n"
	conn.Write(append([]byte(h), body...))
}

// httpDate formatea como nginx/Go lo hacen en wire: RFC1123 con GMT.
func httpDate(t time.Time) string {
	return t.UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT")
}

// errBytes construye la respuesta completa (para tests y uso interno).
func errBytes(status string, body []byte, now time.Time) []byte {
	h := "HTTP/1.1 " + status + "\r\n" +
		"Server: nginx\r\n" +
		"Date: " + httpDate(now) + "\r\n" +
		"Content-Type: text/html\r\n" +
		fmt.Sprintf("Content-Length: %d\r\n", len(body)) +
		"Connection: close\r\n\r\n"
	return append([]byte(h), body...)
}
