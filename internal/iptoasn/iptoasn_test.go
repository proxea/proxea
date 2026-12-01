package iptoasn

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const sampleTSV = `# comentario
1.0.0.0	1.0.0.255	13335	AU	CLOUDFLARENET
1.0.1.0	1.0.3.255	24482	CN	CQGT-AP China
5.5.0.0	5.5.255.255	0	XX	Not routed
8.8.8.0	8.8.8.255	15169	US	GOOGLE
2001:db8::	2001:db8::ffff	64500	XX	TEST-V6
`

func newTestDB(t *testing.T, body string) *DB {
	t.Helper()
	entries, err := parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return &DB{entries: entries}
}

func TestParseAndLookup(t *testing.T) {
	d := newTestDB(t, sampleTSV)
	if d.Len() != 4 { // AS0 se descarta
		t.Fatalf("entries=%d, esperaba 4", d.Len())
	}
	// dentro del primer rango
	asn, cc, ok := d.Lookup("1.0.0.33")
	if !ok || cc != "AU" || !strings.HasPrefix(asn, "AS13335") {
		t.Fatalf("lookup 1.0.0.33: %q %q %v", asn, cc, ok)
	}
	// límite exacto del rango
	if _, _, ok := d.Lookup("1.0.3.255"); !ok {
		t.Fatal("borde end debió matchear")
	}
	if _, _, ok := d.Lookup("1.0.1.0"); !ok {
		t.Fatal("borde start debió matchear")
	}
	// agujero entre rangos
	if _, _, ok := d.Lookup("2.0.0.1"); ok {
		t.Fatal("IP sin rango no debió resolver")
	}
	// AS0 descartado → agujero
	if _, _, ok := d.Lookup("5.5.5.5"); ok {
		t.Fatal("AS0 debió quedar fuera")
	}
	// v6
	asn, cc, ok = d.Lookup("2001:db8::1234")
	if !ok || asn != "AS64500 TEST-V6" || cc != "XX" {
		t.Fatalf("lookup v6: %q %q %v", asn, cc, ok)
	}
	// basura
	if _, _, ok := d.Lookup("no-es-ip"); ok {
		t.Fatal("string inválido resolvió")
	}
	// DB nil / vacía → fail-open
	var nilDB *DB
	if _, _, ok := nilDB.Lookup("1.0.0.1"); ok {
		t.Fatal("DB nil resolvió")
	}
}

func TestParseGzip(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.Write([]byte(sampleTSV))
	gz.Close()
	d := &DB{}
	n, err := d.Load(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if n != 4 {
		t.Fatalf("gzip parse: %d entradas", n)
	}
	if _, _, ok := d.Lookup("8.8.8.8"); !ok {
		t.Fatal("lookup tras gzip falló")
	}
}

func TestRefreshFromHTTP(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.Write([]byte(sampleTSV))
	gz.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(buf.Bytes())
	}))
	defer srv.Close()

	cache := t.TempDir() + "/ip2asn.tsv.gz"
	d := New(srv.URL, cache, 0)
	if err := d.Refresh(); err != nil {
		t.Fatal(err)
	}
	if _, cc, ok := d.Lookup("8.8.8.8"); !ok || cc != "US" {
		t.Fatal("refresh no cargó la tabla")
	}
	// cache quedó en disco y arranca offline
	d2 := New("", cache, 0)
	if d2.Len() != 4 {
		t.Fatalf("cache no hidrató: %d", d2.Len())
	}
}

func TestRefreshFailOpen(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer srv.Close()
	d := New(srv.URL, "", 0)
	if err := d.Refresh(); err == nil {
		t.Fatal("refresh 500 sin error")
	}
	if _, _, ok := d.Lookup("8.8.8.8"); ok {
		t.Fatal("lookup con tabla vacía resolvió")
	}
}
