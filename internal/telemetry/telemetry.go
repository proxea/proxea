// Package telemetry emite eventos de auditoría en JSONL append-only.
// Nunca escribe secretos: solo metadatos del request.
//
// Hash-chain anti-reescritura: cada línea lleva "chain" = sha256 hex de
// (chainAnterior + JSON-de-la-línea-sin-chain). Al abrir un archivo que
// ya existe se lee la última línea y su chain siembra el siguiente
// evento — un log rotado/continuado encadena. Si la semilla no se puede
// leer → "genesis". Un evento borrado o editado rompe la cadena a
// partir de él; Verify() la recomputa offline.
package telemetry

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// genesisSeed es el chain previo del primer evento de una cadena
// (archivo nuevo, último evento legacy sin chain, o semilla ilegible).
const genesisSeed = "genesis"

// Event es una línea del audit log.
type Event struct {
	TS       time.Time `json:"ts"`
	IP       string    `json:"ip"`
	Method   string    `json:"method"`
	Path     string    `json:"path"`
	UA       string    `json:"ua,omitempty"`
	Country  string    `json:"country,omitempty"`
	ASN      string    `json:"asn,omitempty"`
	FastHit  string    `json:"fast_hit,omitempty"`
	Score    float64   `json:"score,omitempty"`
	ScoreKey string    `json:"score_key,omitempty"` // entidad de scoring (/64 en IPv6) si difiere de ip
	Decision string    `json:"decision"`            // allow|deny|tarpit|rate|preflight
	Reason   string    `json:"reason"`
	// Observed distingue enforcement real de enforcement hipotético en
	// observe mode. Si es true, Decision/Reason describen lo que el edge
	// HABRÍA hecho (deny/tarpit/…) pero el request siguió al upstream;
	// upstream_status muestra lo que realmente respondió el origen. Si el
	// campo está ausente, Decision describe el outcome real: un deny sin
	// observed fue bloqueado de verdad; un allow pasó sin enforcement.
	// Los requests que habrían pasado de todas formas no llevan el flag.
	Observed bool    `json:"observed,omitempty"`
	Latency  float64 `json:"latency_ms,omitempty"`
	Upstream int     `json:"upstream_status,omitempty"`
	// Vhost: dominio del vhost que sirvió el request (vacío = backend
	// default o ruta prefix). Aditivo — no cambia el schema previo.
	Vhost string `json:"vhost,omitempty"`
	// WAFRules: ids de reglas Coraza/CRS que matchearon (detection:
	// observable qué HABRÍA bloqueado; blocking: el request ya es 403).
	// Capado a 8 ids para no inflar la línea.
	WAFRules []string `json:"waf_rules,omitempty"`
	// Chain: sha256(prevChain + JSON de esta línea sin el campo chain).
	// Va último en el struct → serializa siempre al final de la línea,
	// así un verificador la recompone cortando el sufijo ,"chain":"…".
	Chain string `json:"chain,omitempty"`
}

// Logger escribe JSONL thread-safe.
type Logger struct {
	mu    sync.Mutex
	f     *os.File
	enc   *json.Encoder
	chain string // último chain emitido; arranca en genesisSeed
}

// Open abre (o crea) el archivo de audit. path "-" → stdout.
// Si el archivo ya trae líneas, siembra la cadena con el chain de la
// última (reinicio del edge → la cadena sigue, no arranca de cero).
func Open(path string) (*Logger, error) {
	l := &Logger{chain: genesisSeed}
	if path == "-" {
		l.f, l.enc = os.Stdout, json.NewEncoder(os.Stdout)
		return l, nil
	}
	if seed := tailChain(path); seed != "" {
		l.chain = seed
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0640)
	if err != nil {
		return nil, err
	}
	l.f, l.enc = f, json.NewEncoder(f)
	return l, nil
}

// Write añade un evento. Trunca path/UA largos para no inflar el log.
// Calcula el chain ANTES de serializar: hash del chain previo + el JSON
// del evento sin el campo chain.
func (l *Logger) Write(e Event) {
	if len(e.Path) > 300 {
		e.Path = e.Path[:300]
	}
	if len(e.UA) > 200 {
		e.UA = e.UA[:200]
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e.Chain = ""
	if raw, err := json.Marshal(e); err == nil {
		sum := sha256.Sum256(append([]byte(l.chain), raw...))
		l.chain = hex.EncodeToString(sum[:])
		e.Chain = l.chain
	}
	l.enc.Encode(e)
}

func (l *Logger) Close() {
	if l.f != os.Stdout && l.f != nil {
		l.f.Close()
	}
}

// tailChain lee el chain de la ÚLTIMA línea no vacía del archivo
// (solo la cola — audit logs crecen sin tope). "" si el archivo no
// existe, está vacío o la última línea no trae chain parseable.
func tailChain(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() == 0 {
		return ""
	}
	const tail = 128 << 10 // 128 KB de cola sobra para una línea JSONL
	var off int64
	if st.Size() > tail {
		off = st.Size() - tail
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return ""
	}
	var last []byte
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 256<<10), 1024<<10)
	for sc.Scan() {
		if b := bytes.TrimSpace(sc.Bytes()); len(b) > 0 {
			last = append([]byte(nil), b...)
		}
	}
	_, chain, ok := stripChain(last)
	if !ok {
		return ""
	}
	return chain
}

// chainTag es el separador literal del campo chain al final de la
// línea: `,"chain":"<64hex>"}`. Como Chain es el último campo del
// struct, ese substring solo puede aparecer una vez por línea —
// un `"` dentro de un valor string se serializa escapado.
var chainTag = []byte(`,"chain":"`)

// stripChain parte una línea JSONL en (payload-sin-chain, chain).
// ok=false si la línea no trae chain o no parsea como JSON.
func stripChain(line []byte) (payload []byte, chain string, ok bool) {
	var probe struct {
		Chain string `json:"chain"`
	}
	if json.Unmarshal(line, &probe) != nil || probe.Chain == "" {
		return nil, "", false
	}
	i := bytes.LastIndex(line, chainTag)
	if i < 0 {
		return nil, "", false
	}
	// la línea es {...,"chain":"hex"}: cortar el tag deja el marshal
	// sin chain — falta reponer la '}' que cerraba el objeto.
	payload = make([]byte, 0, i+1)
	payload = append(payload, line[:i]...)
	payload = append(payload, '}')
	return payload, probe.Chain, true
}

// chainOf recomputa el chain esperado de una línea: sha256 hex de
// (prevChain + payload-sin-chain). Es la misma fórmula que usa Write.
func chainOf(prevChain string, payload []byte) string {
	sum := sha256.Sum256(append([]byte(prevChain), payload...))
	return hex.EncodeToString(sum[:])
}

// Verify recomputa la cadena del archivo completo y devuelve cuántas
// líneas encadenadas verificó ok. Falla en la PRIMERA línea cuyo chain
// declarado no coincide con el recomputado (evento editado o borrado
// arriba). Líneas sin chain (legacy, anteriores a la feature) no se
// verifican pero reinician prev a genesis — idéntico al seeding de
// Open, así una cadena reanudada tras líneas viejas sigue validando.
func Verify(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	prev := genesisSeed
	verified := 0
	lineNo := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 256<<10), 1024<<10)
	for sc.Scan() {
		lineNo++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		payload, chain, ok := stripChain(line)
		if !ok {
			prev = genesisSeed // línea legacy: re-inicia la cadena
			continue
		}
		if want := chainOf(prev, payload); want != chain {
			return verified, fmt.Errorf("chain rota en línea %d (verify=%d ok)", lineNo, verified)
		}
		prev = chain
		verified++
	}
	return verified, sc.Err()
}
