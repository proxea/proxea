package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"
)

type latencyStats struct {
	Count  int64   `json:"count"`
	MinMS  float64 `json:"min_ms"`
	P50MS  float64 `json:"p50_ms"`
	P90MS  float64 `json:"p90_ms"`
	P95MS  float64 `json:"p95_ms"`
	P99MS  float64 `json:"p99_ms"`
	MeanMS float64 `json:"mean_ms"`
	MaxMS  float64 `json:"max_ms"`
}

type loadParams struct {
	URL             string
	Concurrency     int
	Duration        time.Duration
	Warmup          time.Duration
	RequestTimeout  time.Duration
	ResponseBodyLen int
}

type loadResult struct {
	URL                string         `json:"url"`
	Concurrency        int            `json:"concurrency"`
	DurationSeconds    float64        `json:"duration_seconds"`
	WarmupSeconds      float64        `json:"warmup_seconds"`
	StartedAt          time.Time      `json:"started_at"`
	EndedAt            time.Time      `json:"ended_at"`
	Requests           int64          `json:"requests"`
	TransportErrors    int64          `json:"transport_errors"`
	UnexpectedStatus   int64          `json:"unexpected_status"`
	BytesRead          int64          `json:"bytes_read"`
	RequestsPerSecond  float64        `json:"requests_per_second"`
	LatencyMS          latencyStats   `json:"latency_ms"`
	Statuses           map[string]int `json:"statuses"`
	ErrorSamples       []string       `json:"error_samples,omitempty"`
	ResponseBodyBytes  int            `json:"response_body_bytes"`
	ClientHeaderDetail string         `json:"client_header_detail"`
}

type loadWorker struct {
	address string
	request []byte
	timeout time.Duration

	conn   net.Conn
	reader *bufio.Reader

	latencies        []time.Duration
	statuses         map[string]int
	bytesRead        int64
	transportErrors  int64
	unexpectedStatus int64
	errorSamples     []string
}

// runLoadCmd exposes the load generator as a standalone subcommand. The
// orchestrator uses the same runLoad implementation in-process, so both paths
// measure with identical code.
func runLoadCmd(args []string) error {
	fs := flag.NewFlagSet("load", flag.ContinueOnError)
	target := fs.String("url", "", "target URL (required)")
	connections := fs.Int("connections", 64, "concurrent persistent HTTP/1.1 connections")
	duration := fs.Duration("duration", 10*time.Second, "measurement duration")
	warmup := fs.Duration("warmup", 2*time.Second, "warmup duration (not counted)")
	timeout := fs.Duration("request-timeout", 5*time.Second, "per-request deadline")
	out := fs.String("out", "", "write JSON result here instead of stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *target == "" {
		return errors.New("-url is required")
	}

	res, err := runLoad(loadParams{
		URL:            *target,
		Concurrency:    *connections,
		Duration:       *duration,
		Warmup:         *warmup,
		RequestTimeout: *timeout,
	})
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if *out == "" {
		_, err = os.Stdout.Write(raw)
		return err
	}
	return os.WriteFile(*out, raw, 0o644)
}

// runLoad is a closed-loop persistent-connection benchmark. Each worker owns
// exactly one TCP connection and issues the next request only after completely
// reading the previous response. Latencies are therefore client-observed
// service times under that concurrency, not open-loop arrival times.
//
// Workers run continuously through warmup and the measurement window instead
// of stopping at a post-warmup barrier. A barrier would artificially restart
// all connections in lockstep; on a tiny fixed response that batching can
// persist and distort both latency and upstream keep-alive behavior.
func runLoad(params loadParams) (loadResult, error) {
	var res loadResult
	if params.Concurrency < 1 || params.Concurrency > 1024 {
		return res, fmt.Errorf("concurrency must be between 1 and 1024 (got %d)", params.Concurrency)
	}
	if params.Duration <= 0 {
		return res, fmt.Errorf("duration must be positive")
	}
	if params.Warmup < 0 {
		return res, fmt.Errorf("warmup cannot be negative")
	}
	if params.RequestTimeout <= 0 {
		params.RequestTimeout = 5 * time.Second
	}

	target, err := url.Parse(params.URL)
	if err != nil || target.Scheme != "http" || target.Host == "" {
		return res, fmt.Errorf("only absolute http URLs are supported: %q", params.URL)
	}
	address := target.Host
	if target.Port() == "" {
		address = net.JoinHostPort(target.Hostname(), "80")
	}

	// Fail fast if the target is not even accepting TCP connections. The real
	// workers still establish their own persistent connections during warmup.
	probe, err := net.DialTimeout("tcp", address, 500*time.Millisecond)
	if err != nil {
		return res, fmt.Errorf("target %s is not reachable: %w", address, err)
	}
	_ = probe.Close()

	workers := make([]*loadWorker, params.Concurrency)
	for i := range workers {
		clientIP := benchClientIP(i)
		workers[i] = &loadWorker{
			address:  address,
			request:  buildHTTPRequest(target, clientIP),
			timeout:  params.RequestTimeout,
			statuses: make(map[string]int),
		}
	}

	var finished sync.WaitGroup
	finished.Add(params.Concurrency)
	measureStart := time.Now().Add(params.Warmup)
	measureEnd := measureStart.Add(params.Duration)

	for i, w := range workers {
		go func(i int, w *loadWorker) {
			defer finished.Done()
			defer w.closeConn()

			for time.Now().Before(measureEnd) {
				status, n, latency, err := w.exchange()
				finishedAt := time.Now()
				// Only completions inside the global measurement window count.
				// Warmup and post-deadline responses are still fully read so the
				// persistent connection remains in sync; they simply do not enter
				// latency or throughput data.
				if finishedAt.Before(measureStart) || finishedAt.After(measureEnd) {
					continue
				}
				if err != nil {
					w.transportErrors++
					if len(w.errorSamples) < 3 {
						w.errorSamples = append(w.errorSamples, err.Error())
					}
					continue
				}
				w.latencies = append(w.latencies, latency)
				w.statuses[strconv.Itoa(status)]++
				w.bytesRead += n
				if status != http.StatusOK {
					w.unexpectedStatus++
				}
			}
		}(i, w)
	}

	finished.Wait()
	measureFinished := time.Now()

	var all []time.Duration
	statuses := make(map[string]int)
	var bytesRead, transportErrors, unexpectedStatus int64
	errorSamples := make([]string, 0, 6)
	for _, w := range workers {
		all = append(all, w.latencies...)
		for status, n := range w.statuses {
			statuses[status] += n
		}
		bytesRead += w.bytesRead
		transportErrors += w.transportErrors
		unexpectedStatus += w.unexpectedStatus
		for _, sample := range w.errorSamples {
			if len(errorSamples) < 6 {
				errorSamples = append(errorSamples, sample)
			}
		}
	}

	var requests int64
	for _, n := range statuses {
		requests += int64(n)
	}

	res = loadResult{
		URL:                params.URL,
		Concurrency:        params.Concurrency,
		DurationSeconds:    params.Duration.Seconds(),
		WarmupSeconds:      params.Warmup.Seconds(),
		StartedAt:          measureStart.UTC(),
		EndedAt:            measureFinished.UTC(),
		Requests:           requests,
		TransportErrors:    transportErrors,
		UnexpectedStatus:   unexpectedStatus,
		BytesRead:          bytesRead,
		RequestsPerSecond:  float64(requests) / params.Duration.Seconds(),
		LatencyMS:          summarizeLatencies(all),
		Statuses:           statuses,
		ErrorSamples:       errorSamples,
		ResponseBodyBytes:  int(bytesRead / maxInt64(requests, 1)),
		ClientHeaderDetail: "GET with User-Agent, Accept, Accept-Encoding: identity, X-Real-IP and X-Forwarded-For; one fixed test client IP per connection",
	}
	return res, nil
}

// exchange writes one request on the worker's persistent connection and reads
// the complete response. The returned latency ends after the body is drained,
// matching the client-visible completion time. The caller decides whether the
// sample belongs to warmup or the measurement window.
func (w *loadWorker) exchange() (int, int64, time.Duration, error) {
	if err := w.ensureConn(); err != nil {
		return 0, 0, 0, err
	}
	_ = w.conn.SetDeadline(time.Now().Add(w.timeout))
	started := time.Now()
	if _, err := w.conn.Write(w.request); err != nil {
		w.closeConn()
		return 0, 0, 0, fmt.Errorf("write request: %w", err)
	}
	resp, err := http.ReadResponse(w.reader, nil)
	if err != nil {
		w.closeConn()
		return 0, 0, 0, fmt.Errorf("read response headers: %w", err)
	}
	n, readErr := drainBody(resp.Body)
	closeErr := resp.Body.Close()
	latency := time.Since(started)
	if readErr != nil {
		w.closeConn()
		return 0, n, latency, fmt.Errorf("read response body: %w", readErr)
	}
	if closeErr != nil {
		w.closeConn()
		return 0, n, latency, fmt.Errorf("close response body: %w", closeErr)
	}
	if resp.Close {
		w.closeConn()
	}
	return resp.StatusCode, n, latency, nil
}

func (w *loadWorker) ensureConn() error {
	if w.conn != nil {
		return nil
	}
	dialer := net.Dialer{Timeout: w.timeout, KeepAlive: 30 * time.Second}
	conn, err := dialer.Dial("tcp", w.address)
	if err != nil {
		return fmt.Errorf("dial %s: %w", w.address, err)
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}
	w.conn = conn
	w.reader = bufio.NewReaderSize(conn, 16*1024)
	return nil
}

func (w *loadWorker) closeConn() {
	if w.conn != nil {
		_ = w.conn.Close()
		w.conn = nil
		w.reader = nil
	}
}

func drainBody(r io.Reader) (int64, error) {
	var total int64
	var scratch [1024]byte
	for {
		n, err := r.Read(scratch[:])
		total += int64(n)
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

func buildHTTPRequest(target *url.URL, clientIP string) []byte {
	path := target.RequestURI()
	if path == "" {
		path = "/"
	}
	return []byte("GET " + path + " HTTP/1.1\r\n" +
		"Host: " + target.Host + "\r\n" +
		"User-Agent: proxea-bench/" + benchVersion + "\r\n" +
		"Accept: application/json\r\n" +
		"Accept-Encoding: identity\r\n" +
		"X-Real-IP: " + clientIP + "\r\n" +
		"X-Forwarded-For: " + clientIP + "\r\n" +
		"\r\n")
}

// benchClientIP uses the RFC 2544 benchmarking range 198.18.0.0/15. One
// worker keeps one address for the lifetime of its connection, which is what a
// fronting nginx would put in X-Real-IP for distinct concurrent clients.
func benchClientIP(worker int) string {
	second := 18 + ((worker / (250 * 256)) % 2)
	third := (worker / 250) % 256
	fourth := worker%250 + 1
	return "198." + strconv.Itoa(second) + "." + strconv.Itoa(third) + "." + strconv.Itoa(fourth)
}

func summarizeLatencies(values []time.Duration) latencyStats {
	var out latencyStats
	if len(values) == 0 {
		return out
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	out.Count = int64(len(values))
	out.MinMS = durationMS(values[0])
	out.MaxMS = durationMS(values[len(values)-1])
	out.P50MS = durationMS(percentile(values, 0.50))
	out.P90MS = durationMS(percentile(values, 0.90))
	out.P95MS = durationMS(percentile(values, 0.95))
	out.P99MS = durationMS(percentile(values, 0.99))
	var sum time.Duration
	for _, v := range values {
		sum += v
	}
	out.MeanMS = durationMS(sum / time.Duration(len(values)))
	return out
}

// percentile uses nearest-rank percentiles over already-sorted values.
func percentile(sorted []time.Duration, q float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	if q <= 0 {
		return sorted[0]
	}
	if q >= 1 {
		return sorted[len(sorted)-1]
	}
	rank := int(math.Ceil(q * float64(len(sorted))))
	if rank < 1 {
		rank = 1
	}
	if rank > len(sorted) {
		rank = len(sorted)
	}
	return sorted[rank-1]
}

func durationMS(d time.Duration) float64 {
	return float64(d.Nanoseconds()) / 1e6
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
