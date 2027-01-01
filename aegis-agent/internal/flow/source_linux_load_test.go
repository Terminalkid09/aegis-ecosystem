//go:build linux

package flow

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestLinuxFlowLoadProbe is the reproducible isolated load probe for the
// conntrack source. It stays skipped in normal runs and runs only inside a
// disposable privileged container with an isolated network namespace
// (AEGIS_FLOW_LOAD_PROBE=1, root, active hooks, nf_conntrack_acct=1).
//
// The traffic generator runs in a separate child process so /proc/self/stat
// measures only the flow listener/table, not the client/server sockets. The
// workload is short loopback TCP connections closed with RST (SO_LINGER=0)
// to avoid TIME_WAIT/ephemeral-port exhaustion across tens of thousands of
// flows. Each phase reports offered/completed throughput, listener CPU and
// RSS, sampled/evicted/dropped counters, and dial-to-echo latency. Limits and
// the measured numbers are recorded in docs/benchmarks/5.0/network-flow-quality.md.
const (
	loadProbeEnv      = "AEGIS_FLOW_LOAD_PROBE"
	loadHelperEnv     = "AEGIS_FLOW_LOAD_HELPER"
	loadHelperRateEnv = "AEGIS_FLOW_LOAD_RATE"
	loadHelperDurEnv  = "AEGIS_FLOW_LOAD_DURATION_MS"
	loadHelperHoldEnv = "AEGIS_FLOW_LOAD_HOLD"
	loadHelperWorkers = 16
	holdRampRate      = 1500
	loadFrameLen      = 64
	loadQueueCap      = 8192
	loadWaitIdle      = 10 * time.Second
)

type loadLatency struct {
	N   int     `json:"n"`
	Min float64 `json:"min_ms"`
	Avg float64 `json:"avg_ms"`
	P50 float64 `json:"p50_ms"`
	P95 float64 `json:"p95_ms"`
	P99 float64 `json:"p99_ms"`
	Max float64 `json:"max_ms"`
}

type loadHelperResult struct {
	Mode           string      `json:"mode"`
	RateTarget     int         `json:"rate_target"`
	RequestedMs    int64       `json:"requested_duration_ms"`
	Completed      int64       `json:"completed"`
	Errors         int64       `json:"errors"`
	FrameBytes     int64       `json:"frame_bytes"`
	StartUnixNano  int64       `json:"start_unix_nano"`
	EndUnixNano    int64       `json:"end_unix_nano"`
	WallMs         float64     `json:"wall_ms"`
	CPUMs          float64     `json:"cpu_ms"`
	RSSBytes       int64       `json:"rss_bytes"`
	HWMBytes       int64       `json:"hwm_bytes"`
	Latency        loadLatency `json:"latency"`
	HoldTarget     int         `json:"hold_target,omitempty"`
	HoldConnected  int         `json:"hold_connected,omitempty"`
	HoldSetupMs    float64     `json:"hold_setup_ms,omitempty"`
	SetupError     string      `json:"setup_error,omitempty"`
	FirstErrorText string      `json:"first_error,omitempty"`
}

type selfSnapshot struct {
	at       time.Time
	cpuUS    int64
	rssBytes int64
	hwmBytes int64
}

func takeSelfSnapshot() selfSnapshot {
	ticks := int64(0)
	if data, err := os.ReadFile("/proc/self/stat"); err == nil {
		s := string(data)
		if i := strings.LastIndex(s, ")"); i >= 0 {
			fields := strings.Fields(s[i+1:])
			if len(fields) > 12 {
				u, err1 := strconv.ParseInt(fields[11], 10, 64)
				st, err2 := strconv.ParseInt(fields[12], 10, 64)
				if err1 == nil && err2 == nil {
					ticks = u + st
				}
			}
		}
	}
	rssKB, _ := readCostField("/proc/self/status", "VmRSS:")
	hwmKB, _ := readCostField("/proc/self/status", "VmHWM:")
	return selfSnapshot{at: time.Now(), cpuUS: ticks * 10000, rssBytes: rssKB * 1024, hwmBytes: hwmKB * 1024}
}

func (s selfSnapshot) deltaMS(prev selfSnapshot) float64 {
	return float64(s.cpuUS-prev.cpuUS) / 1000
}

func summarizeLoadLatency(in []time.Duration) loadLatency {
	if len(in) == 0 {
		return loadLatency{}
	}
	ds := append([]time.Duration(nil), in...)
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	var total time.Duration
	for _, d := range ds {
		total += d
	}
	pct := func(p int) time.Duration {
		idx := (len(ds)*p+99)/100 - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(ds) {
			idx = len(ds) - 1
		}
		return ds[idx]
	}
	ms := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
	return loadLatency{
		N:   len(ds),
		Min: ms(ds[0]),
		Avg: ms(total / time.Duration(len(ds))),
		P50: ms(pct(50)),
		P95: ms(pct(95)),
		P99: ms(pct(99)),
		Max: ms(ds[len(ds)-1]),
	}
}

// TestLinuxFlowLoadGeneratorHelper is not a test: it is the child-process
// traffic generator started by TestLinuxFlowLoadProbe. It skips unless
// invoked with AEGIS_FLOW_LOAD_HELPER=1 by the parent.
func TestLinuxFlowLoadGeneratorHelper(t *testing.T) {
	if os.Getenv(loadHelperEnv) != "1" {
		t.Skip("helper process only")
	}
	rate, _ := strconv.Atoi(os.Getenv(loadHelperRateEnv))
	durMS, _ := strconv.Atoi(os.Getenv(loadHelperDurEnv))
	hold, _ := strconv.Atoi(os.Getenv(loadHelperHoldEnv))
	if durMS <= 0 {
		durMS = 1000
	}
	result := runLoadGenerator(rate, time.Duration(durMS)*time.Millisecond, hold)
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal helper result: %v", err)
	}
	fmt.Printf("LOAD_HELPER %s\n", raw)
}

func runLoadGenerator(rate int, duration time.Duration, hold int) loadHelperResult {
	res := loadHelperResult{Mode: "paced", RateTarget: rate, RequestedMs: duration.Milliseconds()}
	if rate == 0 {
		res.Mode = "unthrottled"
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		res.SetupError = err.Error()
		return res
	}
	defer ln.Close()
	addr := ln.Addr().String()
	var serverWG sync.WaitGroup
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			serverWG.Add(1)
			go func(c net.Conn) {
				defer serverWG.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, loadFrameLen)
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
				if _, err := c.Write(buf); err != nil {
					return
				}
				// Wait for the client's RST close so the server side does
				// not send a FIN with unread client data still pending.
				_, _ = io.Copy(io.Discard, c)
			}(conn)
		}
	}()
	defer func() {
		_ = ln.Close()
		serverWG.Wait()
	}()

	// Hold connections make the concurrent-flow scenario reproducible: they
	// are established at a sub-ceiling ramp rate (so the new-flow sampler
	// admits all of them into the table), then kept open while the paced
	// churn workload runs. The helper announces LOAD_HELPER_READY after the
	// ramp and a settle pause, so the parent measures only churn load with
	// the table already holding the concurrent entries.
	var holdClients []net.Conn
	var holdServer []net.Conn
	var holdLn net.Listener
	var holdAcceptWG sync.WaitGroup
	if hold > 0 {
		var err error
		holdLn, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			res.SetupError = "hold listen: " + err.Error()
			return res
		}
		var holdMu sync.Mutex
		holdAcceptWG.Add(1)
		go func() {
			defer holdAcceptWG.Done()
			for {
				conn, err := holdLn.Accept()
				if err != nil {
					return
				}
				holdMu.Lock()
				holdServer = append(holdServer, conn)
				holdMu.Unlock()
			}
		}()
		closeHold := func() {
			for _, conn := range holdClients {
				if tcp, ok := conn.(*net.TCPConn); ok {
					_ = tcp.SetLinger(0)
				}
				_ = conn.Close()
			}
			_ = holdLn.Close()
			holdAcceptWG.Wait()
			holdMu.Lock()
			for _, conn := range holdServer {
				_ = conn.Close()
			}
			holdMu.Unlock()
		}
		setupStart := time.Now()
		attempted := 0
		firstHoldErr := ""
		addr := holdLn.Addr().String()
		rampTicker := time.NewTicker(5 * time.Millisecond)
		for attempted < hold {
			<-rampTicker.C
			target := int(time.Since(setupStart).Seconds() * holdRampRate)
			if target > hold {
				target = hold
			}
			for attempted < target {
				attempted++
				conn, err := net.DialTimeout("tcp4", addr, 3*time.Second)
				if err != nil {
					if firstHoldErr == "" {
						firstHoldErr = err.Error()
					}
					continue
				}
				holdClients = append(holdClients, conn)
			}
		}
		rampTicker.Stop()
		res.HoldTarget = hold
		res.HoldConnected = len(holdClients)
		if res.HoldConnected != hold {
			res.SetupError = fmt.Sprintf("hold setup connected %d/%d: %s", res.HoldConnected, hold, firstHoldErr)
			closeHold()
			return res
		}
		// Let the sampler window roll over before churn starts.
		time.Sleep(1100 * time.Millisecond)
		res.HoldSetupMs = float64(time.Since(setupStart)) / float64(time.Millisecond)
		defer closeHold()
	}

	frame := bytes.Repeat([]byte("l"), loadFrameLen)
	jobs := make(chan struct{}, 256)
	type workerResult struct {
		completed int64
		errors    int64
		bytes     int64
		latency   []time.Duration
		firstErr  string
	}
	results := make(chan workerResult, loadHelperWorkers)
	var wg sync.WaitGroup
	for i := 0; i < loadHelperWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var out workerResult
			buf := make([]byte, loadFrameLen)
			for range jobs {
				start := time.Now()
				conn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
				if err != nil {
					out.errors++
					if out.firstErr == "" {
						out.firstErr = err.Error()
					}
					continue
				}
				if tcp, ok := conn.(*net.TCPConn); ok {
					_ = tcp.SetLinger(0)
				}
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := conn.Write(frame); err == nil {
					if _, err = io.ReadFull(conn, buf); err == nil {
						out.completed++
						out.bytes += int64(loadFrameLen * 2)
						out.latency = append(out.latency, time.Since(start))
					} else {
						out.errors++
						if out.firstErr == "" {
							out.firstErr = err.Error()
						}
					}
				} else {
					out.errors++
					if out.firstErr == "" {
						out.firstErr = err.Error()
					}
				}
				_ = conn.Close()
			}
			results <- out
		}()
	}

	if os.Getenv(loadHelperEnv) == "1" {
		fmt.Printf("LOAD_HELPER_READY\n")
	}
	startSnap := takeSelfSnapshot()
	start := time.Now()
	deadline := start.Add(duration)
	if rate > 0 {
		// Dispatch in 5 ms batches to avoid per-flow timer overhead while
		// still pacing close to the requested offered rate.
		batch := rate / 200
		if batch < 1 {
			batch = 1
		}
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for time.Now().Before(deadline) {
			select {
			case <-ticker.C:
				for i := 0; i < batch; i++ {
					jobs <- struct{}{}
				}
			case <-time.After(time.Until(deadline)):
				goto doneDispatch
			}
		}
	doneDispatch:
	} else {
		for time.Now().Before(deadline) {
			jobs <- struct{}{}
		}
	}
	close(jobs)
	wg.Wait()
	endSnap := takeSelfSnapshot()
	res.StartUnixNano = start.UnixNano()
	res.EndUnixNano = endSnap.at.UnixNano()
	res.WallMs = float64(endSnap.at.Sub(start)) / float64(time.Millisecond)
	res.CPUMs = endSnap.deltaMS(startSnap)
	res.RSSBytes = endSnap.rssBytes
	res.HWMBytes = endSnap.hwmBytes
	var allLatency []time.Duration
	for i := 0; i < loadHelperWorkers; i++ {
		wr := <-results
		res.Completed += wr.completed
		res.Errors += wr.errors
		res.FrameBytes += wr.bytes
		if res.FirstErrorText == "" && wr.firstErr != "" {
			res.FirstErrorText = wr.firstErr
		}
		allLatency = append(allLatency, wr.latency...)
	}
	res.Latency = summarizeLoadLatency(allLatency)
	return res
}

func runLoadHelperProcess(t *testing.T, rate int, duration time.Duration, hold int, onReady func()) loadHelperResult {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("executable: %v", err)
	}
	cmd := exec.Command(exe, "-test.run=^TestLinuxFlowLoadGeneratorHelper$", "-test.count=1", "-test.v=false")
	cmd.Env = append(os.Environ(),
		loadProbeEnv+"=1",
		loadHelperEnv+"=1",
		loadHelperRateEnv+"="+strconv.Itoa(rate),
		loadHelperDurEnv+"="+strconv.FormatInt(duration.Milliseconds(), 10),
		loadHelperHoldEnv+"="+strconv.Itoa(hold),
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("helper stdout: %v", err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	var result loadHelperResult
	found := false
	ready := false
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "LOAD_HELPER_READY" {
			ready = true
			if onReady != nil {
				onReady()
			}
			continue
		}
		if !strings.HasPrefix(line, "LOAD_HELPER ") {
			continue
		}
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "LOAD_HELPER ")), &result); err != nil {
			t.Fatalf("decode helper result: %v", err)
		}
		found = true
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("helper failed: %v", err)
	}
	if !found {
		t.Fatal("helper produced no LOAD_HELPER result line")
	}
	if result.SetupError != "" {
		t.Fatalf("helper setup failed: %s", result.SetupError)
	}
	if !ready {
		t.Fatal("helper produced no LOAD_HELPER_READY line")
	}
	return result
}

func TestLinuxFlowLoadProbe(t *testing.T) {
	if os.Getenv(loadProbeEnv) != "1" {
		t.Skip("set AEGIS_FLOW_LOAD_PROBE=1 inside a disposable isolated container")
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_NET_ADMIN and CAP_NET_RAW")
	}
	if !conntrackHooksActiveInNetns() {
		t.Fatal("load probe requires active conntrack hooks in this netns")
	}
	acct := readCostTrim("/proc/sys/net/netfilter/nf_conntrack_acct")
	if acct != "1" {
		t.Fatalf("load probe requires nf_conntrack_acct=1 in this netns, got %q", acct)
	}
	t.Logf("PROBE load_config: kernel=%s acct=%s gomaxprocs=%d numcpu=%d table_cap=%d rate_ceiling=%d queue_cap=%d workers=%d frame_len=%d traffic=loopback_tcp_rst",
		readCostTrim("/proc/sys/kernel/osrelease"), acct, runtime.GOMAXPROCS(0), runtime.NumCPU(), CapServer, RateServer, loadQueueCap, loadHelperWorkers, loadFrameLen)

	events := make(chan Record, loadQueueCap)
	var queueDropped atomic.Int64
	var sentEvents atomic.Int64
	tb := NewTable(CapServer, func(rec Record) {
		select {
		case events <- rec:
			sentEvents.Add(1)
		default:
			queueDropped.Add(1)
		}
	})
	tb.SetSampler(NewSampler(RateServer))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := StartConntrackListener(ctx, tb); err != nil {
		t.Fatalf("start conntrack: %v", err)
	}
	st0 := tb.Stats()
	if st0.Sensor != SensorConntrack || st0.SourceHealth != "ok" || st0.Counters != "conntrack_dump_refresh" {
		t.Fatalf("initial conntrack status = %+v", st0)
	}

	var collectorWG sync.WaitGroup
	var closedEvents, expiredEvents, otherEvents, processed atomic.Int64
	collectorWG.Add(1)
	go func() {
		defer collectorWG.Done()
		for {
			select {
			case rec := <-events:
				switch rec.State {
				case StateClosed:
					closedEvents.Add(1)
				case StateExpired:
					expiredEvents.Add(1)
				default:
					otherEvents.Add(1)
				}
				processed.Add(1)
			case <-ctx.Done():
				for {
					select {
					case rec := <-events:
						switch rec.State {
						case StateClosed:
							closedEvents.Add(1)
						case StateExpired:
							expiredEvents.Add(1)
						default:
							otherEvents.Add(1)
						}
						processed.Add(1)
					default:
						return
					}
				}
			}
		}
	}()

	phaseDur := 6 * time.Second
	if v := os.Getenv("AEGIS_FLOW_LOAD_DURATION_MS"); v != "" {
		if ms, err := strconv.Atoi(v); err == nil && ms >= 500 {
			phaseDur = time.Duration(ms) * time.Millisecond
		}
	}
	repeats := 1
	if v := os.Getenv("AEGIS_FLOW_LOAD_REPEAT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 20 {
			repeats = n
		}
	}
	type loadPhase struct {
		name string
		rate int
		hold int
	}
	phaseDefs := []loadPhase{
		{"r6_1x", RateServer, 0},
		{"r6_2x", 2 * RateServer, 0},
		{"r6_concurrent_10k", RateServer, 10000},
		{"unthrottled", 0, 0},
	}
	selected := map[string]bool{}
	for _, name := range strings.Split(os.Getenv("AEGIS_FLOW_LOAD_PHASES"), ",") {
		if name = strings.TrimSpace(name); name != "" {
			selected[name] = true
		}
	}
	phases := make([]loadPhase, 0, len(phaseDefs))
	for _, def := range phaseDefs {
		if len(selected) == 0 {
			if def.hold == 0 {
				phases = append(phases, def)
			}
			continue
		}
		if selected[def.name] {
			phases = append(phases, def)
		}
	}
	if len(phases) == 0 {
		t.Fatal("AEGIS_FLOW_LOAD_PHASES selected no known phase")
	}
	warmupMs := 0
	if v := os.Getenv("AEGIS_FLOW_LOAD_WARMUP_MS"); v != "" {
		if ms, err := strconv.Atoi(v); err == nil && ms >= 500 && ms <= 120000 {
			warmupMs = ms
		}
	}
	if warmupMs > 0 {
		warm := runLoadHelperProcess(t, RateServer, time.Duration(warmupMs)*time.Millisecond, 0, nil)
		if err := waitCostIdle(tb, loadWaitIdle); err != nil {
			t.Fatalf("warm-up idle: %v", err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for processed.Load() < sentEvents.Load() && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(1100 * time.Millisecond)
		t.Logf("PROBE load_warmup requested_ms=%d completed=%d errors=%d gen_wall_ms=%.3f idle_settle_ms=1100", warmupMs, warm.Completed, warm.Errors, warm.WallMs)
	}
	for repeat := 1; repeat <= repeats; repeat++ {
		for _, phase := range phases {
			if err := waitCostIdle(tb, loadWaitIdle); err != nil {
				t.Fatalf("%s: pre-phase idle: %v", phase.name, err)
			}
			var stBefore Stats
			var closedBefore, expiredBefore, otherBefore, qBefore int64
			var phaseStartSnap selfSnapshot
			ready := false
			gen := runLoadHelperProcess(t, phase.rate, phaseDur, phase.hold, func() {
				phaseStartSnap = takeSelfSnapshot()
				stBefore = tb.Stats()
				closedBefore = closedEvents.Load()
				expiredBefore = expiredEvents.Load()
				otherBefore = otherEvents.Load()
				qBefore = queueDropped.Load()
				ready = true
			})
			if !ready {
				t.Fatal("helper did not signal READY")
			}
			genReturn := time.Now()
			genEndSnap := takeSelfSnapshot()
			closedAtReturn := closedEvents.Load() - closedBefore
			expiredAtReturn := expiredEvents.Load() - expiredBefore
			activeAtReturn := tb.Stats().Active
			if gen.Errors > 0 {
				t.Logf("PROBE load_warn phase=%s repeat=%d generator_errors=%d first_error=%q", phase.name, repeat, gen.Errors, gen.FirstErrorText)
			}
			if gen.HoldTarget > 0 {
				t.Logf("PROBE load_hold phase=%s repeat=%d target=%d connected=%d setup_ms=%.3f", phase.name, repeat, gen.HoldTarget, gen.HoldConnected, gen.HoldSetupMs)
			}
			idleStart := time.Now()
			if err := waitCostIdle(tb, loadWaitIdle); err != nil {
				t.Fatalf("%s: post-phase idle: %v (stats=%+v)", phase.name, err, tb.Stats())
			}
			idleWait := time.Since(idleStart)
			drainStart := time.Now()
			deadline := time.Now().Add(2 * time.Second)
			for processed.Load() < sentEvents.Load() && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			drainWait := time.Since(drainStart)
			pendingEvents := sentEvents.Load() - processed.Load()
			tb.mu.Lock()
			sampledOutPending := len(tb.sampledOut)
			tb.mu.Unlock()
			endSnap := takeSelfSnapshot()
			stAfter := tb.Stats()
			closedDelta := closedEvents.Load() - closedBefore
			expiredDelta := expiredEvents.Load() - expiredBefore
			otherDelta := otherEvents.Load() - otherBefore
			qDelta := queueDropped.Load() - qBefore
			sampledDelta := stAfter.Sampled - stBefore.Sampled
			emittedDelta := stAfter.Emitted - stBefore.Emitted
			evictedDelta := stAfter.Evicted - stBefore.Evicted
			badDelta := stAfter.BadRecord - stBefore.BadRecord
			droppedDelta := stAfter.Dropped - stBefore.Dropped
			sourceDroppedDelta := stAfter.SourceDropped - stBefore.SourceDropped
			baselineActive := int64(stBefore.Active)
			admittedDelta := stAfter.Admitted - stBefore.Admitted
			admittedExpected := gen.Completed - sampledDelta
			// Two honest views of loss:
			// - table_unaccounted: entries admitted (or live at READY) that did
			//   not end in a closed/expired emission. Admitted counts table
			//   entries, including live flows re-admitted after eviction.
			// - generator_unaccounted: completed generator flows beyond sampler
			//   rejections that never produced a closed/expired emission; this
			//   exposes netlink/queue loss before Observe. It is negative for the
			//   held-connection phase because baseline live flows also terminate,
			//   so missing_events uses table_unaccounted there.
			tableUnaccounted := baselineActive + admittedDelta - closedDelta - expiredDelta - int64(stAfter.Active)
			generatorUnaccounted := gen.Completed - sampledDelta - closedDelta - expiredDelta
			missing := generatorUnaccounted
			if phase.hold > 0 {
				missing = tableUnaccounted
			}
			genRate := float64(gen.Completed) / (gen.WallMs / 1000)
			evRate := float64(closedDelta) / (gen.WallMs / 1000)
			listenerPhaseCPU := genEndSnap.deltaMS(phaseStartSnap)
			listenerPhaseWall := genEndSnap.at.Sub(phaseStartSnap.at)
			listenerDrainCPU := endSnap.deltaMS(genEndSnap)
			listenerCPU := endSnap.deltaMS(phaseStartSnap)
			listenerWall := endSnap.at.Sub(phaseStartSnap.at)
			t.Logf("PROBE load phase=%s repeat=%d rate_target=%d hold_target=%d hold_connected=%d baseline_active=%d requested_ms=%d completed=%d errors=%d gen_wall_ms=%.3f gen_cpu_ms=%.3f gen_cpu_pct=%.2f achieved_flows_s=%.0f event_flows_s=%.0f latency[%s] helper_return_ms=%.3f active_at_return=%d closed_at_return=%d expired_at_return=%d idle_wait_ms=%.3f drain_wait_ms=%.3f pending_events=%d sampled_out_pending=%d listener_phase_wall_ms=%.3f listener_phase_cpu_ms=%.3f listener_phase_cpu_pct=%.2f listener_drain_cpu_ms=%.3f listener_wall_ms=%.3f listener_cpu_ms=%.3f listener_cpu_pct=%.2f rss_bytes=%d hwm_bytes=%d rss_delta_bytes=%d 	emitted_delta=%d admitted_delta=%d closed_events=%d expired_events=%d other_events=%d sampled_delta=%d admitted_expected=%d sample_factor=%d evicted_delta=%d table_dropped_delta=%d bad_delta=%d queue_dropped_delta=%d source_dropped_delta=%d missing_events=%d table_unaccounted_events=%d generator_unaccounted_events=%d source_health=%s counters=%s",
				phase.name, repeat, phase.rate, gen.HoldTarget, gen.HoldConnected, baselineActive, phaseDur.Milliseconds(), gen.Completed, gen.Errors,
				gen.WallMs, gen.CPUMs, costCPUPercent(gen.CPUMs, time.Duration(gen.WallMs)*time.Millisecond),
				genRate, evRate, loadLatencyString(gen.Latency),
				float64(genReturn.Sub(phaseStartSnap.at))/float64(time.Millisecond), activeAtReturn, closedAtReturn, expiredAtReturn, float64(idleWait)/float64(time.Millisecond), float64(drainWait)/float64(time.Millisecond), pendingEvents, sampledOutPending,
				float64(listenerPhaseWall)/float64(time.Millisecond), listenerPhaseCPU, costCPUPercent(listenerPhaseCPU, listenerPhaseWall), listenerDrainCPU,
				float64(listenerWall)/float64(time.Millisecond), listenerCPU, costCPUPercent(listenerCPU, listenerWall),
				endSnap.rssBytes, endSnap.hwmBytes, endSnap.rssBytes-phaseStartSnap.rssBytes,
				emittedDelta, admittedDelta, closedDelta, expiredDelta, otherDelta, sampledDelta, admittedExpected, stAfter.SampleFactor,
				evictedDelta, droppedDelta, badDelta, qDelta, sourceDroppedDelta, missing, tableUnaccounted, generatorUnaccounted, stAfter.SourceHealth, stAfter.Counters)
			if stAfter.SourceHealth != "ok" || stAfter.Counters != "conntrack_dump_refresh" || stAfter.Sensor != SensorConntrack {
				t.Fatalf("%s: degraded source status: %+v", phase.name, stAfter)
			}
			if stAfter.Active != 0 {
				t.Fatalf("%s: active=%d after idle", phase.name, stAfter.Active)
			}
		}
	}
	finalSnap := takeSelfSnapshot()
	cancel()
	collectorWG.Wait()
	st := tb.Stats()
	if st.Active != 0 || st.SourceHealth != "ok" || st.Counters != "conntrack_dump_refresh" {
		t.Fatalf("final load status = %+v", st)
	}
	t.Logf("PROBE load_final: emitted=%d admitted=%d sampled=%d evicted=%d table_dropped=%d bad=%d queue_dropped=%d source_dropped=%d sample_factor=%d rss_bytes=%d hwm_bytes=%d",
		st.Emitted, st.Admitted, st.Sampled, st.Evicted, st.Dropped, st.BadRecord, queueDropped.Load(), st.SourceDropped, st.SampleFactor, finalSnap.rssBytes, finalSnap.hwmBytes)
}

func loadLatencyString(l loadLatency) string {
	return fmt.Sprintf("n=%d avg=%.3fms min=%.3fms p50=%.3fms p95=%.3fms p99=%.3fms max=%.3fms",
		l.N, l.Avg, l.Min, l.P50, l.P95, l.P99, l.Max)
}
