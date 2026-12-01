package feed

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

const listBody = `# comentario
; otro comentario
1.2.3.4
10.0.0.0/8  # inline comment
5.6.7.8 ; nota
basura-invalida
192.168.0.0/16
999.999.999.999

`

func TestFeeds_RefreshAndListed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(listBody))
		}))
	defer srv.Close()

	f := New(0, map[string]string{"testfeed": srv.URL})
	f.RefreshAll()

	if got := f.Listed("1.2.3.4"); got != "testfeed" {
		t.Fatalf("1.2.3.4 -> %q, esperaba testfeed", got)
	}
	if got := f.Listed("10.55.66.77"); got != "testfeed" {
		t.Fatalf("10.55.66.77 (cidr) -> %q", got)
	}
	if got := f.Listed("8.8.8.8"); got != "" {
		t.Fatalf("8.8.8.8 listada: %q", got)
	}
	if got := f.Listed("no-es-ip"); got != "" {
		t.Fatalf("ip invalida listada: %q", got)
	}
}

func TestFeeds_BadSourceKeepsGoing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(500)
		}))
	defer srv.Close()

	f := New(0, map[string]string{"roto": srv.URL})
	f.RefreshAll() // no debe panickear
	if got := f.Listed("1.2.3.4"); got != "" {
		t.Fatalf("listo ip tras feed roto: %q", got)
	}
}

func TestFeeds_NoAutoRefresh(t *testing.T) {
	f := New(0*time.Second, map[string]string{})
	time.Sleep(20 * time.Millisecond)
	if got := f.Listed("1.2.3.4"); got != "" {
		t.Fatalf("listo ip sin feeds: %q", got)
	}
}
