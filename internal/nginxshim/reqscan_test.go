package nginxshim

import (
	"strings"
	"testing"
)

// Cada caso reproduce un probe ejecutado contra nginx/1.29.3 real
// (server_tokens off) en la investigación del issue #3 — la tabla es
// el comportamiento medido, no una suposición.
func TestScanRequestMatrix(t *testing.T) {
	cases := []struct {
		name   string
		block  string // request line + headers, sin terminador final
		want   verdict
		http09 bool
	}{
		// baseline válidas
		{"get simple", "GET /x HTTP/1.1\r\nHost: a\r\nConnection: close\r\n", vPass, false},
		{"post simple", "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n", vPass, false},
		{"head simple", "HEAD /x HTTP/1.1\r\nHost: a\r\n", vPass, false},
		{"http10 sin host", "GET /x HTTP/1.0\r\n", vPass, false},
		{"http10 con host", "GET /x HTTP/1.0\r\nHost: a\r\n", vPass, false},
		{"http12 valida", "GET /x HTTP/1.2\r\nHost: a\r\n", vPass, false},
		{"espacios multiples", "GET  /x  HTTP/1.1\r\nHost: a\r\n", vPass, false},
		{"metodo desconocido mayusculas", "FROBNICATE /x HTTP/1.1\r\nHost: a\r\n", vPass, false},
		{"metodo con dash", "M-SEARCH /x HTTP/1.1\r\nHost: a\r\n", vPass, false},
		{"metodo con underscore", "X_Y /x HTTP/1.1\r\nHost: a\r\n", vPass, false},
		{"header sin colon ignorado", "GET /x HTTP/1.1\r\nHost: a\r\nBadLine\r\n", vPass, false},
		{"absolute uri", "GET http://example.com/x HTTP/1.1\r\nHost: a\r\n", vPass, false},
		{"lf suelto tolerado", "GET /x HTTP/1.1\nHost: a\n", vPass, false},

		// 0.9 — nginx sirve body-only
		{"http09 sin version", "GET /x\r\n", vPass, true},

		// 400 — método
		{"metodo minuscula", "get /x HTTP/1.1\r\nHost: a\r\n", v400, false},
		{"metodo mixto", "Get /x HTTP/1.1\r\nHost: a\r\n", v400, false},
		{"metodo con digito", "X2 /x HTTP/1.1\r\nHost: a\r\n", v400, false},

		// 400 — versión/estructura
		{"tab en request line", "GET\t/x\tHTTP/1.1\r\nHost: a\r\n", v400, false},
		{"trailing junk tras version", "GET /x HTTP/1.1 extra\r\nHost: a\r\n", v400, false},
		{"missing uri", "GET  HTTP/1.1\r\nHost: a\r\n", v400, false},
		{"garbage total", "\x00\x01\x02\xff\xfe\r\n", v400, false},

		// 505
		{"http9.9", "GET /x HTTP/9.9\r\nHost: a\r\n", v505, false},
		{"http2 string", "GET /x HTTP/2\r\nHost: a\r\n", v505, false},
		{"http2.0", "GET /x HTTP/2.0\r\nHost: a\r\n", v505, false},

		// 400 — URI
		{"uri sin slash", "GET foo HTTP/1.1\r\nHost: a\r\n", v400, false},
		{"options star", "OPTIONS * HTTP/1.1\r\nHost: a\r\n", v400, false},
		{"nul percent-encoded", "GET /x%00y HTTP/1.1\r\nHost: a\r\n", v400, false},

		// 400 — Host
		{"sin host http11", "GET /x HTTP/1.1\r\nConnection: close\r\n", v400, false},
		{"host vacio", "GET /x HTTP/1.1\r\nHost:\r\n", v400, false},
		{"host vacio espacio", "GET /x HTTP/1.1\r\nHost: \r\n", v400, false},
		{"host duplicado", "GET /x HTTP/1.1\r\nHost: a\r\nHost: b\r\n", v400, false},

		// 400 — header malformado
		{"espacio antes de colon", "GET /x HTTP/1.1\r\nHost: a\r\nX-Foo : v\r\n", v400, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// el terminador nunca forma parte del bloque — lo añade el scaner
			block := []byte(strings.TrimSuffix(tc.block, "\r\n"))
			got := scanRequest(block)
			if got.verdict != tc.want {
				t.Errorf("verdict = %v, esperaba %v", got.verdict, tc.want)
			}
			if got.http09 != tc.http09 {
				t.Errorf("http09 = %v, esperaba %v", got.http09, tc.http09)
			}
		})
	}
}

// Los límites medidos: request line de exactamente 8192 bytes con CRLF
// pasa; 8193 → 414. Header line igual; bloque total > 32768 → 400.
func TestLimitsMeasured(t *testing.T) {
	// "GET /" + a*n + " HTTP/1.1" + CRLF == 8192 en n=8176 (medido nginx)
	mk := func(n int) []byte {
		return []byte("GET /" + strings.Repeat("a", n) + " HTTP/1.1")
	}
	if scanRequest(mk(8176)).verdict != vPass {
		// ojo: sin host — en 1.1 eso es 400. Mejor medir largo aparte:
		// esta función usa el bloque sin headers; el verdict relevante
		// es que NO sea 414.
		if scanRequest(mk(8176)).verdict == v414 {
			t.Error("8176 no debería ser 414 — es el último válido medido")
		}
	}
	if scanRequest(mk(8177)).verdict != v414 {
		t.Error("8177 debería ser 414 — primer inválido medido")
	}
}

// La longitud de la request line se evalúa en el scanner del conn,
// pero la función de apoyo debe existir y ser correcta.
func TestLineLenRule(t *testing.T) {
	// 5 + n + 9 + 2(crlf) <= 8192 → n <= 8176
	if !reqLineOK(8192) {
		t.Error("8192 exacto debe pasar")
	}
	if reqLineOK(8193) {
		t.Error("8193 debe disparar 414")
	}
}
