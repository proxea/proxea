// Credential canary (v1.6): marcadores de credenciales-trampa que el
// control empuja en el pull (campo cred_canaries). Un POST a una
// auth_path cuyo body contiene el marcador = una credencial filtrada
// en uso (credential stuffing con listas que llevan el cebo) → score
// de firma + deny seco. El cuerpo se snifea hasta un tope y se repone
// íntegro para que el request siga su pipeline normal si no hay hit.
package proxy

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
)

// credSniffCap: bytes máximos de body que se inspeccionan buscando el
// marcador. Los bodies de login son chicos (form/json con user+pass);
// el tope evita leer uploads grandes sin necesidad. Lo leído se repone
// siempre — el upstream recibe el body completo aunque no haya hit.
const credSniffCap = 64 << 10 // 64 KiB

// CredCanaries es la lista de marcadores (strings literales, típicos
// "pxc_<hex>") que el control empuja. Swap atómico igual que Canaries:
// Set reemplaza todo; Match es lock-free en request path.
type CredCanaries struct {
	v atomic.Value // []string marcadores
}

// Set normaliza (trim, ignora vacíos) y guarda la lista vigente.
// Los marcadores son case-sensitive: una credencial es un literal.
func (c *CredCanaries) Set(markers []string) {
	if c == nil {
		return
	}
	norm := make([]string, 0, len(markers))
	for _, m := range markers {
		if m = strings.TrimSpace(m); m != "" {
			norm = append(norm, m)
		}
	}
	c.v.Store(norm)
}

// List devuelve los marcadores vigentes (cache persist, tests).
func (c *CredCanaries) List() []string {
	if c == nil {
		return nil
	}
	if l, ok := c.v.Load().([]string); ok {
		return l
	}
	return nil
}

// Match devuelve el marcador contenido en body, o "".
// Búsqueda literal byte a byte — el marcador puede venir dentro de
// form-urlencoded, JSON o multipart: contains lo encuentra igual.
func (c *CredCanaries) Match(body []byte) string {
	l := c.List()
	if len(l) == 0 || len(body) == 0 {
		return ""
	}
	for _, m := range l {
		if bytes.Contains(body, []byte(m)) {
			return m
		}
	}
	return ""
}

// sniffCredCanary lee hasta credSniffCap del body buscando un
// marcador. Devuelve el marcador si hubo hit. REPONE el body leído
// sobre el remanente: el upstream siempre recibe el body completo
// (la request sigue siendo proxy-able aunque el snifeo falle).
func (e *Edge) sniffCredCanary(r *http.Request) (string, bool) {
	marks := e.credCanaries.List()
	if len(marks) == 0 || r.Body == nil || r.Body == http.NoBody {
		return "", false
	}
	buf, _ := io.ReadAll(io.LimitReader(r.Body, credSniffCap))
	// reponer lo leído + lo que falte por leer: body íntegro de nuevo.
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(buf), r.Body))
	if m := e.credCanaries.Match(buf); m != "" {
		return m, true
	}
	return "", false
}
