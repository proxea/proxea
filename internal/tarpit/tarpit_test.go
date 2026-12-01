package tarpit

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestServe_Writes403AndDrips(t *testing.T) {
	rec := httptest.NewRecorder()
	start := time.Now()
	Serve(rec, 0.3)
	elapsed := time.Since(start)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("code=%d, esperaba 403", rec.Code)
	}
	if elapsed < 300*time.Millisecond {
		t.Fatalf("salio en %v, esperaba >=300ms", elapsed)
	}
	if !strings.Contains(rec.Body.String(), `"status":"denied"`) {
		t.Fatalf("body sin payload denied")
	}
}

func TestServe_DoneChannelEarlyExit(t *testing.T) {
	done := make(chan struct{})
	SetDoneChannel(done)
	defer SetDoneChannel(nil)

	go func() {
		time.Sleep(100 * time.Millisecond)
		close(done)
	}()

	rec := httptest.NewRecorder()
	start := time.Now()
	Serve(rec, 5) // deadline largo — debe cortar por doneCh
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("no corto por doneCh en %v", elapsed)
	}
}
