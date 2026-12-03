package telemetry

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWrite_Roundtrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Write(Event{
		TS:       time.Unix(1700000000, 0),
		IP:       "1.2.3.4",
		Method:   "GET",
		Path:     "/api/x",
		UA:       "bot/1",
		Decision: "deny",
		Reason:   "sqli_meta",
		Score:    92,
	})
	l.Close()

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var e Event
	if err := json.NewDecoder(bufio.NewReader(f)).Decode(&e); err != nil {
		t.Fatal(err)
	}
	if e.IP != "1.2.3.4" || e.Decision != "deny" || e.Reason != "sqli_meta" || e.Score != 92 {
		t.Fatalf("evento mal escrito: %+v", e)
	}
}

func TestObservedOmitempty(t *testing.T) {
	normal, _ := json.Marshal(Event{Decision: "allow", Reason: "ok"})
	if bytes.Contains(normal, []byte(`"observed"`)) {
		t.Fatalf("evento normal serializó observed=false: %s", normal)
	}
	obs, _ := json.Marshal(Event{Decision: "deny", Reason: "honeypot", Observed: true})
	if !bytes.Contains(obs, []byte(`"observed":true`)) {
		t.Fatalf("evento observado sin flag: %s", obs)
	}
}

func TestWrite_Truncates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, _ := Open(path)
	l.Write(Event{
		TS: time.Now(), IP: "1.1.1.1", Method: "GET",
		Path:     "/" + strings.Repeat("a", 500),
		UA:       strings.Repeat("u", 300),
		Decision: "allow", Reason: "ok",
	})
	l.Close()

	f, _ := os.Open(path)
	defer f.Close()
	var e Event
	json.NewDecoder(bufio.NewReader(f)).Decode(&e)
	if len(e.Path) != 300 {
		t.Fatalf("path no truncado: %d", len(e.Path))
	}
	if len(e.UA) != 200 {
		t.Fatalf("ua no truncado: %d", len(e.UA))
	}
}

// readLines devuelve las líneas no vacías del archivo (crudas).
func readLines(t *testing.T, path string) [][]byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out [][]byte
	for _, l := range bytes.Split(raw, []byte("\n")) {
		if l = bytes.TrimSpace(l); len(l) > 0 {
			out = append(out, l)
		}
	}
	return out
}

func ev(dec string) Event {
	return Event{TS: time.Unix(1700000000, 0), IP: "1.2.3.4",
		Method: "GET", Path: "/x", Decision: dec, Reason: "t"}
}

// TestChain_Links: cada evento encadena con el anterior desde genesis.
func TestChain_Links(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Write(ev("allow"))
	l.Write(ev("deny"))
	l.Write(ev("tarpit"))
	l.Close()

	lines := readLines(t, path)
	if len(lines) != 3 {
		t.Fatalf("líneas=%d esperaba 3", len(lines))
	}
	prev := genesisSeed
	for i, line := range lines {
		payload, chain, ok := stripChain(line)
		if !ok || len(chain) != 64 {
			t.Fatalf("línea %d sin chain válido: %s", i+1, line)
		}
		if want := chainOf(prev, payload); want != chain {
			t.Fatalf("línea %d chain=%s esperaba %s", i+1, chain, want)
		}
		prev = chain
	}
	if n, err := Verify(path); err != nil || n != 3 {
		t.Fatalf("Verify=%d,%v esperaba 3,nil", n, err)
	}
}

// TestChain_ReseedOnReopen: reabrir siembra con el chain de la última
// línea — el evento nuevo encadena con la historia previa.
func TestChain_ReseedOnReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, _ := Open(path)
	l.Write(ev("allow"))
	l.Write(ev("deny"))
	l.Write(ev("tarpit"))
	l.Close()

	l2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l2.Write(ev("allow"))
	l2.Close()

	lines := readLines(t, path)
	if len(lines) != 4 {
		t.Fatalf("líneas=%d esperaba 4", len(lines))
	}
	prev := genesisSeed
	for i, line := range lines {
		payload, chain, ok := stripChain(line)
		if !ok {
			t.Fatalf("línea %d sin chain", i+1)
		}
		if want := chainOf(prev, payload); want != chain {
			t.Fatalf("línea %d no encadena tras reopen: %s vs %s", i+1, chain, want)
		}
		prev = chain
	}
	// el 4º evento NO parte de genesis: enlaza con el chain real de la 3ª
	p3, c3, _ := stripChain(lines[2])
	p4, c4, _ := stripChain(lines[3])
	_ = p3
	if want := chainOf(c3, p4); want != c4 {
		t.Fatalf("4º evento no enlazó con el 3º: %s vs %s", c4, want)
	}
	if n, err := Verify(path); err != nil || n != 4 {
		t.Fatalf("Verify=%d,%v esperaba 4,nil", n, err)
	}
}

// TestChain_Recompute: fórmula explícita sha256(prev + json-sin-chain).
func TestChain_Recompute(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, _ := Open(path)
	l.Write(Event{TS: time.Unix(1700000000, 0), IP: "8.8.8.8",
		Method: "POST", Path: "/login", Decision: "deny", Reason: "waf"})
	l.Close()

	line := readLines(t, path)[0]
	payload, declared, ok := stripChain(line)
	if !ok {
		t.Fatal("línea sin chain")
	}
	sum := sha256.Sum256(append([]byte(genesisSeed), payload...))
	if hex.EncodeToString(sum[:]) != declared {
		t.Fatalf("recompute distinto: %s", declared)
	}
	// el payload sin chain re-parsea al evento original
	var e Event
	if err := json.Unmarshal(payload, &e); err != nil || e.IP != "8.8.8.8" {
		t.Fatalf("payload mal cortado: %v %+v", err, e)
	}
}

// TestChain_TamperDetect: editar o borrar un evento rompe la cadena.
func TestChain_TamperDetect(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, _ := Open(path)
	l.Write(ev("allow"))
	l.Write(ev("deny"))
	l.Write(ev("tarpit"))
	l.Close()
	if _, err := Verify(path); err != nil {
		t.Fatalf("archivo íntegro no verificó: %v", err)
	}

	// edición: reescribir línea 2 con otro decision
	raw, _ := os.ReadFile(path)
	lines := bytes.Split(raw, []byte("\n"))
	var e2 Event
	json.Unmarshal(lines[1], &e2)
	e2.Decision = "allow" // atacante maquilla un deny
	mut, _ := json.Marshal(e2)
	lines[1] = append(mut, '\n')
	tampered := filepath.Join(t.TempDir(), "tampered.jsonl")
	os.WriteFile(tampered, bytes.Join(lines, []byte("\n")), 0o600)
	if _, err := Verify(tampered); err == nil {
		t.Fatal("edición de evento no detectada por Verify")
	}

	// borrado: sacar la línea 2 entera
	lines2 := bytes.Split(raw, []byte("\n"))
	deleted := filepath.Join(t.TempDir(), "deleted.jsonl")
	os.WriteFile(deleted, bytes.Join(
		append(lines2[:1], lines2[2:]...), []byte("\n")), 0o600)
	if _, err := Verify(deleted); err == nil {
		t.Fatal("evento borrado no detectado por Verify")
	}
}

// TestChain_LegacySeed: archivo con línea vieja sin chain → el evento
// nuevo arranca desde genesis y Verify valida solo la parte encadenada.
func TestChain_LegacySeed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	os.WriteFile(path, []byte(
		`{"ts":"2025-01-01T00:00:00Z","ip":"1.1.1.1","method":"GET","path":"/old","decision":"allow","reason":"x"}`+"\n"), 0o600)
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Write(ev("allow"))
	l.Close()
	lines := readLines(t, path)
	if len(lines) != 2 {
		t.Fatalf("líneas=%d", len(lines))
	}
	payload, chain, ok := stripChain(lines[1])
	if !ok {
		t.Fatal("evento nuevo sin chain")
	}
	if want := chainOf(genesisSeed, payload); want != chain {
		t.Fatalf("tras legacy no arrancó de genesis: %s vs %s", chain, want)
	}
	if n, err := Verify(path); err != nil || n != 1 {
		t.Fatalf("Verify=%d,%v esperaba 1,nil", n, err)
	}
}
