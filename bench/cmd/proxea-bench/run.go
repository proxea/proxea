package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	backendAddr = "127.0.0.1:18080"
	bareAddr    = "127.0.0.1:18081"
	benchPath   = "/bench"
)

type scenarioSpec struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"` // direct | bare | edge
	Description string `json:"description"`
	Config      string `json:"config,omitempty"`
}

var defaultScenarios = []scenarioSpec{
	{Name: "direct", Kind: "direct", Description: "client directly to the trivial backend"},
	{Name: "bare-proxy", Kind: "bare", Description: "featureless net/http/httputil reverse proxy"},
	{Name: "edge-no-crs", Kind: "edge", Config: "edge-no-crs.yaml", Description: "proxea-edge full pipeline with Coraza/CRS disabled"},
	{Name: "edge-crs-pl1", Kind: "edge", Config: "edge-crs-pl1.yaml", Description: "proxea-edge full pipeline with OWASP CRS v4 default PL1"},
}

type preparedScenario struct {
	scenarioSpec
	TargetURL   string `json:"target_url"`
	ConfigPath  string `json:"config_path,omitempty"`
	AuditPath   string `json:"audit_path,omitempty"`
	AdminListen string `json:"admin_listen,omitempty"`
}

type runParameters struct {
	Concurrency    int
	Duration       time.Duration
	Warmup         time.Duration
	Runs           int
	RequestTimeout time.Duration
	SampleInterval time.Duration
	BodyBytes      int
	KeepAudit      bool
	ProxyCooldown  time.Duration
}

type runContext struct {
	repoRoot   string
	executable string
	edgeBinary string
	workDir    string
}

type reportParameters struct {
	Concurrency          int     `json:"concurrency"`
	DurationSeconds      float64 `json:"duration_seconds"`
	WarmupSeconds        float64 `json:"warmup_seconds"`
	RunsPerScenario      int     `json:"runs_per_scenario"`
	RequestTimeoutSecs   float64 `json:"request_timeout_seconds"`
	MemorySampleInterval string  `json:"memory_sample_interval"`
	ProxyCooldown        string  `json:"proxy_cooldown"`
	ResponseBodyBytes    int     `json:"response_body_bytes"`
	Path                 string  `json:"path"`
	HTTP                 string  `json:"http"`
	LoadModel            string  `json:"load_model"`
}

type reportEnvironment struct {
	GOOS              string `json:"goos"`
	GOARCH            string `json:"goarch"`
	GoVersion         string `json:"go_version"`
	LogicalCPU        int    `json:"logical_cpu"`
	BenchVersion      string `json:"bench_version"`
	BenchBinarySHA256 string `json:"bench_binary_sha256,omitempty"`
	EdgeBinarySHA256  string `json:"edge_binary_sha256,omitempty"`
}

type scenarioRunResult struct {
	Scenario    string       `json:"scenario"`
	Round       int          `json:"round"`
	TargetURL   string       `json:"target_url"`
	ConfigPath  string       `json:"config_path,omitempty"`
	Measurement loadResult   `json:"measurement"`
	Memory      *memoryStats `json:"memory,omitempty"`
	Warnings    []string     `json:"warnings,omitempty"`
}

type scenarioSummary struct {
	Scenario                          string  `json:"scenario"`
	Runs                              int     `json:"runs"`
	MedianRequestsPerSecond           float64 `json:"median_requests_per_second"`
	MedianP50MS                       float64 `json:"median_p50_ms"`
	MedianP95MS                       float64 `json:"median_p95_ms"`
	MedianP99MS                       float64 `json:"median_p99_ms"`
	MedianMeanMS                      float64 `json:"median_mean_ms"`
	MedianPeakMemoryBytes             uint64  `json:"median_peak_memory_bytes,omitempty"`
	ThroughputOverheadVsDirectPercent float64 `json:"throughput_overhead_vs_direct_percent,omitempty"`
	ThroughputOverheadVsBarePercent   float64 `json:"throughput_overhead_vs_bare_percent,omitempty"`
	AddedP50MSVsBare                  float64 `json:"added_p50_ms_vs_bare,omitempty"`
	AddedP99MSVsBare                  float64 `json:"added_p99_ms_vs_bare,omitempty"`
	LatencyOverheadP50VsBarePercent   float64 `json:"latency_overhead_p50_vs_bare_percent,omitempty"`
	LatencyOverheadP99VsBarePercent   float64 `json:"latency_overhead_p99_vs_bare_percent,omitempty"`
}

type benchmarkReport struct {
	Version     string              `json:"version"`
	StartedAt   time.Time           `json:"started_at"`
	EndedAt     time.Time           `json:"ended_at"`
	Parameters  reportParameters    `json:"parameters"`
	Environment reportEnvironment   `json:"environment"`
	Scenarios   []preparedScenario  `json:"scenarios"`
	Runs        []scenarioRunResult `json:"runs"`
	Summary     []scenarioSummary   `json:"summary"`
}

// runBenchCmd orchestrates the reproducible matrix: one shared trivial
// backend, then interleaved rounds of direct / bare-proxy / edge measurements.
// Proxy processes are restarted for every measurement so memory and state do
// not leak from one round into the next.
func runBenchCmd(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	edgeBinary := fs.String("edge-binary", defaultEdgeBinary(), "proxea-edge binary (relative paths resolve at the repository root)")
	configDir := fs.String("config-dir", filepath.Join("bench", "config"), "directory containing edge benchmark YAML files")
	workDir := fs.String("work-dir", filepath.Join("bench", "run"), "runtime directory for child logs and audit files")
	out := fs.String("out", "", "JSON report path (default: bench/results/proxea-bench-<timestamp>.json)")
	concurrency := fs.Int("connections", 64, "concurrent persistent HTTP/1.1 connections")
	duration := fs.Duration("duration", 10*time.Second, "measurement duration per run")
	warmup := fs.Duration("warmup", 2*time.Second, "warmup duration per run")
	runs := fs.Int("runs", 3, "runs per scenario, interleaved round-robin")
	requestTimeout := fs.Duration("request-timeout", 5*time.Second, "per-request deadline")
	sampleInterval := fs.Duration("memory-sample-interval", 200*time.Millisecond, "process memory sampling interval")
	proxyCooldown := fs.Duration("proxy-cooldown", 0, "minimum time between the end of one proxy measurement and the start of the next (useful for letting loopback TCP TIME_WAIT state clear)")
	scenarioCSV := fs.String("scenarios", "all", "comma-separated scenarios or 'all'")
	keepAudit := fs.Bool("keep-audit", false, "keep large edge audit JSONL files after each run")
	if err := fs.Parse(args); err != nil {
		return err
	}

	params := runParameters{
		Concurrency:    *concurrency,
		Duration:       *duration,
		Warmup:         *warmup,
		Runs:           *runs,
		RequestTimeout: *requestTimeout,
		SampleInterval: *sampleInterval,
		BodyBytes:      128,
		KeepAudit:      *keepAudit,
		ProxyCooldown:  *proxyCooldown,
	}
	if params.Concurrency < 1 || params.Concurrency > 1024 {
		return fmt.Errorf("connections must be between 1 and 1024")
	}
	if params.Duration <= 0 || params.Warmup < 0 || params.Runs < 1 || params.SampleInterval <= 0 || params.ProxyCooldown < 0 {
		return fmt.Errorf("duration/sample interval must be positive, warmup/cooldown >= 0, runs >= 1")
	}

	repoRoot, err := findRepoRoot()
	if err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve benchmark executable: %w", err)
	}
	ctx := runContext{
		repoRoot:   repoRoot,
		executable: executable,
		edgeBinary: resolveAgainstRoot(repoRoot, *edgeBinary),
		workDir:    resolveAgainstRoot(repoRoot, *workDir),
	}
	configDirAbs := resolveAgainstRoot(repoRoot, *configDir)
	if err := os.MkdirAll(ctx.workDir, 0o755); err != nil {
		return fmt.Errorf("create work dir: %w", err)
	}

	scenarios, err := prepareScenarios(*scenarioCSV, configDirAbs, repoRoot)
	if err != nil {
		return err
	}

	needEdge := false
	for _, sc := range scenarios {
		if sc.Kind == "edge" {
			needEdge = true
		}
	}
	edgeSHA := ""
	if needEdge {
		if _, err := os.Stat(ctx.edgeBinary); err != nil {
			return fmt.Errorf("edge binary %q: %w", ctx.edgeBinary, err)
		}
		edgeSHA, err = fileSHA256(ctx.edgeBinary)
		if err != nil {
			return fmt.Errorf("hash edge binary: %w", err)
		}
	}
	benchSHA, _ := fileSHA256(executable)

	// Fixed ports are part of the reproducible harness. Fail before doing any
	// work if another service is already occupying one of them.
	if err := ensureTCPFree(backendAddr); err != nil {
		return err
	}
	for _, sc := range scenarios {
		switch sc.Kind {
		case "bare":
			if err := ensureTCPFree(bareAddr); err != nil {
				return err
			}
		case "edge":
			listen := strings.TrimPrefix(strings.TrimPrefix(sc.TargetURL, "http://"), "/")
			listen = strings.TrimSuffix(listen, benchPath)
			if err := ensureTCPFree(listen); err != nil {
				return err
			}
			if sc.AdminListen != "" {
				if err := ensureTCPFree(sc.AdminListen); err != nil {
					return err
				}
			}
		}
	}

	outPath := *out
	if outPath == "" {
		outPath = filepath.Join("bench", "results", "proxea-bench-"+time.Now().UTC().Format("20060102T150405Z")+".json")
	}
	outPath = resolveAgainstRoot(repoRoot, outPath)
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}

	reportStarted := time.Now().UTC()
	fmt.Printf("proxea-bench %s: %d scenarios × %d runs, %d connections, %s warmup + %s measured\n",
		benchVersion, len(scenarios), params.Runs, params.Concurrency, params.Warmup, params.Duration)
	fmt.Printf("repository: %s\nreport: %s\n", repoRoot, outPath)

	backendLog := filepath.Join(ctx.workDir, "backend.log")
	backend, err := startChild("backend", ctx.executable,
		[]string{"backend", "-listen", backendAddr, "-body-bytes", fmt.Sprint(params.BodyBytes)},
		ctx.repoRoot, backendLog)
	if err != nil {
		return fmt.Errorf("start backend: %w", err)
	}
	defer stopChild(backend)
	if err := waitTCP(backendAddr, backend, 5*time.Second); err != nil {
		return fmt.Errorf("backend did not become ready: %w", err)
	}
	fmt.Printf("backend ready on http://%s%s (%d-byte body)\n", backendAddr, benchPath, params.BodyBytes)

	allRuns := make([]scenarioRunResult, 0, len(scenarios)*params.Runs)
	var lastProxyEnd time.Time
	for round := 1; round <= params.Runs; round++ {
		for _, sc := range scenarios {
			if sc.Kind != "direct" && params.ProxyCooldown > 0 && !lastProxyEnd.IsZero() {
				if wait := params.ProxyCooldown - time.Since(lastProxyEnd); wait > 0 {
					fmt.Printf("proxy cooldown %s before round %d/%d %s\n", wait.Round(100*time.Millisecond), round, params.Runs, sc.Name)
					time.Sleep(wait)
				}
			}
			fmt.Printf("round %d/%d %-12s ... ", round, params.Runs, sc.Name)
			run, err := executeScenario(sc, round, params, ctx)
			if err != nil {
				fmt.Println("ERROR")
				stopChild(backend)
				return fmt.Errorf("%s round %d: %w", sc.Name, round, err)
			}
			if sc.Kind != "direct" {
				lastProxyEnd = time.Now()
			}
			allRuns = append(allRuns, run)
			warning := ""
			if len(run.Warnings) > 0 {
				warning = " warnings=" + strings.Join(run.Warnings, ";")
			}
			fmt.Printf("%.0f req/s p50=%.3fms p99=%.3fms%s\n",
				run.Measurement.RequestsPerSecond,
				run.Measurement.LatencyMS.P50MS,
				run.Measurement.LatencyMS.P99MS,
				warning)
		}
	}

	reportEnded := time.Now().UTC()
	summary := summarizeRuns(allRuns)
	addRelativeOverheads(summary)
	report := benchmarkReport{
		Version:   benchVersion,
		StartedAt: reportStarted,
		EndedAt:   reportEnded,
		Parameters: reportParameters{
			Concurrency:          params.Concurrency,
			DurationSeconds:      params.Duration.Seconds(),
			WarmupSeconds:        params.Warmup.Seconds(),
			RunsPerScenario:      params.Runs,
			RequestTimeoutSecs:   params.RequestTimeout.Seconds(),
			MemorySampleInterval: params.SampleInterval.String(),
			ProxyCooldown:        params.ProxyCooldown.String(),
			ResponseBodyBytes:    params.BodyBytes,
			Path:                 benchPath,
			HTTP:                 "HTTP/1.1 persistent connections, TCP_NODELAY, no TLS",
			LoadModel:            "closed-loop; one fixed synthetic X-Real-IP per connection",
		},
		Environment: reportEnvironment{
			GOOS:              runtime.GOOS,
			GOARCH:            runtime.GOARCH,
			GoVersion:         runtime.Version(),
			LogicalCPU:        runtime.NumCPU(),
			BenchVersion:      benchVersion,
			BenchBinarySHA256: benchSHA,
			EdgeBinarySHA256:  edgeSHA,
		},
		Scenarios: scenarios,
		Runs:      allRuns,
		Summary:   summary,
	}
	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal report: %w", err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(outPath, raw, 0o644); err != nil {
		return fmt.Errorf("write report: %w", err)
	}

	printSummary(summary, params.Runs)
	fmt.Printf("\nwrote %s\n", outPath)
	return nil
}

func executeScenario(sc preparedScenario, round int, params runParameters, ctx runContext) (scenarioRunResult, error) {
	result := scenarioRunResult{
		Scenario:   sc.Name,
		Round:      round,
		TargetURL:  sc.TargetURL,
		ConfigPath: sc.ConfigPath,
	}

	var child *childProcess
	var err error
	monitoredPID := 0
	switch sc.Kind {
	case "direct":
		// Nothing extra to start; the shared backend is already ready.
	case "bare":
		logPath := filepath.Join(ctx.workDir, fmt.Sprintf("%s-r%d.log", sc.Name, round))
		child, err = startChild(sc.Name, ctx.executable,
			[]string{"bare-proxy", "-listen", bareAddr, "-backend", "http://" + backendAddr},
			ctx.repoRoot, logPath)
		if err != nil {
			return result, fmt.Errorf("start bare proxy: %w", err)
		}
		if err := waitTCP(bareAddr, child, 5*time.Second); err != nil {
			stopChild(child)
			return result, fmt.Errorf("bare proxy did not become ready: %w", err)
		}
		monitoredPID = child.cmd.Process.Pid
	case "edge":
		if sc.AuditPath != "" {
			if err := removeIfExists(sc.AuditPath); err != nil {
				return result, fmt.Errorf("remove prior audit log: %w", err)
			}
		}
		logPath := filepath.Join(ctx.workDir, fmt.Sprintf("%s-r%d.log", sc.Name, round))
		child, err = startChild(sc.Name, ctx.edgeBinary,
			[]string{"-config", sc.ConfigPath}, ctx.repoRoot, logPath)
		if err != nil {
			return result, fmt.Errorf("start edge: %w", err)
		}
		listen := strings.TrimSuffix(strings.TrimPrefix(sc.TargetURL, "http://"), benchPath)
		if err := waitTCP(listen, child, 15*time.Second); err != nil {
			stopChild(child)
			return result, fmt.Errorf("edge did not become ready: %w", err)
		}
		monitoredPID = child.cmd.Process.Pid
	default:
		return result, fmt.Errorf("unknown scenario kind %q", sc.Kind)
	}

	var sampler *memorySampler
	if monitoredPID != 0 {
		sampler = startMemorySampler(monitoredPID, params.SampleInterval)
	}
	measurement, loadErr := runLoad(loadParams{
		URL:            sc.TargetURL,
		Concurrency:    params.Concurrency,
		Duration:       params.Duration,
		Warmup:         params.Warmup,
		RequestTimeout: params.RequestTimeout,
	})
	var mem *memoryStats
	if sampler != nil {
		m := sampler.stop()
		mem = &m
	}
	if child != nil {
		stopChild(child)
		if sc.Kind == "edge" && sc.AuditPath != "" && !params.KeepAudit {
			_ = os.Remove(sc.AuditPath)
		}
	}
	if loadErr != nil {
		return result, loadErr
	}
	result.Measurement = measurement
	result.Memory = mem
	if measurement.TransportErrors > 0 {
		result.Warnings = append(result.Warnings, fmt.Sprintf("%d transport errors", measurement.TransportErrors))
	}
	if measurement.UnexpectedStatus > 0 {
		result.Warnings = append(result.Warnings, fmt.Sprintf("%d non-200 responses", measurement.UnexpectedStatus))
	}
	return result, nil
}

type childProcess struct {
	name    string
	cmd     *exec.Cmd
	logPath string
	done    chan struct{}
	waitErr error
}

func startChild(name, executable string, args []string, dir, logPath string) (*childProcess, error) {
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		return nil, err
	}
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(executable, args...)
	cmd.Dir = dir
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return nil, err
	}
	_ = logFile.Close()
	c := &childProcess{name: name, cmd: cmd, logPath: logPath, done: make(chan struct{})}
	go func() {
		c.waitErr = cmd.Wait()
		close(c.done)
	}()
	return c, nil
}

func stopChild(c *childProcess) {
	if c == nil || c.cmd == nil || c.cmd.Process == nil {
		return
	}
	select {
	case <-c.done:
		return
	default:
	}
	_ = c.cmd.Process.Kill()
	<-c.done
}

func waitTCP(address string, child *childProcess, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if child != nil {
			select {
			case <-child.done:
				return fmt.Errorf("%s exited before listening on %s: %v (log: %s)", child.name, address, child.waitErr, child.logPath)
			default:
			}
		}
		conn, err := net.DialTimeout("tcp", address, 150*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(75 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for %s", address)
}

func ensureTCPFree(address string) error {
	conn, err := net.DialTimeout("tcp", address, 150*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return fmt.Errorf("required benchmark port %s is already in use", address)
	}
	return nil
}

func removeIfExists(path string) error {
	if path == "" {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func prepareScenarios(csv, configDir, repoRoot string) ([]preparedScenario, error) {
	var specs []scenarioSpec
	if strings.TrimSpace(csv) == "" || csv == "all" {
		specs = append(specs, defaultScenarios...)
	} else {
		byName := make(map[string]scenarioSpec, len(defaultScenarios))
		for _, sc := range defaultScenarios {
			byName[sc.Name] = sc
		}
		seen := make(map[string]bool)
		for _, name := range strings.Split(csv, ",") {
			name = strings.TrimSpace(name)
			sc, ok := byName[name]
			if !ok {
				return nil, fmt.Errorf("unknown scenario %q (valid: direct,bare-proxy,edge-no-crs,edge-crs-pl1)", name)
			}
			if seen[name] {
				return nil, fmt.Errorf("scenario %q specified more than once", name)
			}
			seen[name] = true
			specs = append(specs, sc)
		}
	}

	out := make([]preparedScenario, 0, len(specs))
	for _, spec := range specs {
		ps := preparedScenario{scenarioSpec: spec}
		switch spec.Kind {
		case "direct":
			ps.TargetURL = "http://" + backendAddr + benchPath
		case "bare":
			ps.TargetURL = "http://" + bareAddr + benchPath
		case "edge":
			configPath := filepath.Join(configDir, spec.Config)
			cfg, err := readEdgeBenchConfig(configPath)
			if err != nil {
				return nil, err
			}
			if cfg.Listen == "" {
				return nil, fmt.Errorf("%s has no listen address", configPath)
			}
			ps.ConfigPath = configPath
			ps.TargetURL = "http://" + cfg.Listen + benchPath
			ps.AdminListen = cfg.AdminListen
			if cfg.AuditLog != "" {
				ps.AuditPath = resolveAgainstRoot(repoRoot, cfg.AuditLog)
			}
		}
		out = append(out, ps)
	}
	return out, nil
}

type edgeBenchConfig struct {
	Listen      string `yaml:"listen"`
	AdminListen string `yaml:"admin_listen"`
	AuditLog    string `yaml:"audit_log"`
}

func readEdgeBenchConfig(path string) (edgeBenchConfig, error) {
	var cfg edgeBenchConfig
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read edge benchmark config: %w", err)
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("parse edge benchmark config %s: %w", path, err)
	}
	return cfg, nil
}

func findRepoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if st, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil && !st.IsDir() {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found in current directory or any parent")
		}
		dir = parent
	}
}

func resolveAgainstRoot(root, path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(root, path)
}

func defaultEdgeBinary() string {
	if runtime.GOOS == "windows" {
		return filepath.Join("bin", "proxea-edge.exe")
	}
	return filepath.Join("bin", "proxea-edge")
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type memoryStats struct {
	Samples    int    `json:"samples"`
	StartBytes uint64 `json:"start_bytes"`
	EndBytes   uint64 `json:"end_bytes"`
	MeanBytes  uint64 `json:"mean_bytes"`
	PeakBytes  uint64 `json:"peak_bytes"`
	Error      string `json:"error,omitempty"`
}

type memorySampler struct {
	stopCh chan struct{}
	doneCh chan memoryStats
}

func startMemorySampler(pid int, interval time.Duration) *memorySampler {
	s := &memorySampler{stopCh: make(chan struct{}), doneCh: make(chan memoryStats, 1)}
	go func() {
		var stats memoryStats
		var sum float64
		sample := func() {
			b, err := processRSSBytes(pid)
			if err != nil {
				if stats.Error == "" {
					stats.Error = err.Error()
				}
				return
			}
			if stats.Samples == 0 {
				stats.StartBytes = b
			}
			stats.Samples++
			stats.EndBytes = b
			if b > stats.PeakBytes {
				stats.PeakBytes = b
			}
			sum += float64(b)
		}

		sample()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				sample()
			case <-s.stopCh:
				if stats.Samples > 0 {
					stats.MeanBytes = uint64(sum / float64(stats.Samples))
				}
				s.doneCh <- stats
				return
			}
		}
	}()
	return s
}

func (s *memorySampler) stop() memoryStats {
	close(s.stopCh)
	return <-s.doneCh
}

func summarizeRuns(runs []scenarioRunResult) []scenarioSummary {
	order := make([]string, 0)
	grouped := make(map[string][]scenarioRunResult)
	for _, r := range runs {
		if _, ok := grouped[r.Scenario]; !ok {
			order = append(order, r.Scenario)
		}
		grouped[r.Scenario] = append(grouped[r.Scenario], r)
	}

	out := make([]scenarioSummary, 0, len(order))
	for _, name := range order {
		rows := grouped[name]
		rps := make([]float64, 0, len(rows))
		p50 := make([]float64, 0, len(rows))
		p95 := make([]float64, 0, len(rows))
		p99 := make([]float64, 0, len(rows))
		mean := make([]float64, 0, len(rows))
		peakMem := make([]float64, 0, len(rows))
		for _, r := range rows {
			rps = append(rps, r.Measurement.RequestsPerSecond)
			p50 = append(p50, r.Measurement.LatencyMS.P50MS)
			p95 = append(p95, r.Measurement.LatencyMS.P95MS)
			p99 = append(p99, r.Measurement.LatencyMS.P99MS)
			mean = append(mean, r.Measurement.LatencyMS.MeanMS)
			if r.Memory != nil && r.Memory.PeakBytes > 0 {
				peakMem = append(peakMem, float64(r.Memory.PeakBytes))
			}
		}
		out = append(out, scenarioSummary{
			Scenario:                name,
			Runs:                    len(rows),
			MedianRequestsPerSecond: medianFloat(rps),
			MedianP50MS:             medianFloat(p50),
			MedianP95MS:             medianFloat(p95),
			MedianP99MS:             medianFloat(p99),
			MedianMeanMS:            medianFloat(mean),
			MedianPeakMemoryBytes:   uint64(medianFloat(peakMem)),
		})
	}
	return out
}

func addRelativeOverheads(summary []scenarioSummary) {
	var direct, bare *scenarioSummary
	for i := range summary {
		switch summary[i].Scenario {
		case "direct":
			direct = &summary[i]
		case "bare-proxy":
			bare = &summary[i]
		}
	}
	for i := range summary {
		s := &summary[i]
		if direct != nil && direct.MedianRequestsPerSecond > 0 && s.Scenario != "direct" {
			s.ThroughputOverheadVsDirectPercent = 100 * (direct.MedianRequestsPerSecond - s.MedianRequestsPerSecond) / direct.MedianRequestsPerSecond
		}
		if bare != nil && bare.MedianRequestsPerSecond > 0 && s.Scenario != "bare-proxy" {
			s.ThroughputOverheadVsBarePercent = 100 * (bare.MedianRequestsPerSecond - s.MedianRequestsPerSecond) / bare.MedianRequestsPerSecond
			s.AddedP50MSVsBare = s.MedianP50MS - bare.MedianP50MS
			s.AddedP99MSVsBare = s.MedianP99MS - bare.MedianP99MS
			if bare.MedianP50MS > 0 {
				s.LatencyOverheadP50VsBarePercent = 100 * s.AddedP50MSVsBare / bare.MedianP50MS
			}
			if bare.MedianP99MS > 0 {
				s.LatencyOverheadP99VsBarePercent = 100 * s.AddedP99MSVsBare / bare.MedianP99MS
			}
		}
	}
}

func medianFloat(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sort.Float64s(values)
	mid := len(values) / 2
	if len(values)%2 == 1 {
		return values[mid]
	}
	return (values[mid-1] + values[mid]) / 2
}

func printSummary(summary []scenarioSummary, runs int) {
	fmt.Printf("\nmedian of %d run(s) per scenario:\n", runs)
	fmt.Printf("%-14s %12s %10s %10s %10s %14s\n", "scenario", "req/s", "p50 ms", "p95 ms", "p99 ms", "peak mem MiB")
	for _, s := range summary {
		mem := "-"
		if s.MedianPeakMemoryBytes > 0 {
			mem = fmt.Sprintf("%.1f", float64(s.MedianPeakMemoryBytes)/(1024*1024))
		}
		fmt.Printf("%-14s %12.0f %10.3f %10.3f %10.3f %14s\n",
			s.Scenario, s.MedianRequestsPerSecond, s.MedianP50MS, s.MedianP95MS, s.MedianP99MS, mem)
	}
	fmt.Printf("\noverhead vs bare reverse proxy (positive throughput overhead = fewer req/s):\n")
	fmt.Printf("%-14s %16s %14s %14s\n", "scenario", "throughput", "added p50", "added p99")
	for _, s := range summary {
		if s.Scenario == "bare-proxy" {
			continue
		}
		fmt.Printf("%-14s %15.1f%% %12.3fms %12.3fms\n",
			s.Scenario, s.ThroughputOverheadVsBarePercent, s.AddedP50MSVsBare, s.AddedP99MSVsBare)
	}
}
