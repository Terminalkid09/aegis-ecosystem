//go:build linux || windows

package telemetry

import (
	"context"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/host"
	gonet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"
)

// Su Windows Exe() e Username() aprono un handle e il token del processo: su
// ~300 processi a ogni campione erano la parte che faceva salire la CPU a
// picchi del 13% ogni 10 s, con il processo quasi a zero nel mezzo. Nome, path
// e utente di un PID non cambiano (cambiano solo se il PID viene riusato),
// quindi si tengono per 5 minuti; il costo per tick resta su CPU e memoria.
type processMeta struct {
	name string
	path string
	user string
	ppid int32
	at   time.Time
}

const (
	processMetaTTL = 5 * time.Minute
	processMetaMax = 8192
	usersCacheTTL  = time.Minute
	// La lista processi serve a detection e forense, non al grafico host
	// (che usa solo cpu/ram/disco): enumerarla a ogni campione da 10 s
	// significava ~900 chiamate per tick e un picco visibile ogni volta.
	// 30 s e' la stessa finestra con cui il triage guarda un host.
	processListTTL = 30 * time.Second
)

var (
	processMetaMu    sync.Mutex
	processMetaCache = make(map[int32]processMeta)

	usersMu    sync.Mutex
	usersCache []User
	usersAt    time.Time

	procListMu sync.Mutex
	procList   []Process
	procListAt time.Time
)

func cachedProcessMeta(pid int32, now time.Time) (processMeta, bool) {
	processMetaMu.Lock()
	defer processMetaMu.Unlock()
	meta, ok := processMetaCache[pid]
	if !ok || now.Sub(meta.at) >= processMetaTTL {
		return processMeta{}, false
	}
	return meta, true
}

func storeProcessMeta(pid int32, meta processMeta) {
	processMetaMu.Lock()
	defer processMetaMu.Unlock()
	if len(processMetaCache) >= processMetaMax {
		// Un PID riusato ha comunque un nome nuovo; svuotare e' piu' sicuro
		// che crescere senza limite su un host con molti processi brevi.
		processMetaCache = make(map[int32]processMeta, processMetaMax)
	}
	processMetaCache[pid] = meta
}

func enrichSnapshot(ctx context.Context, snap *Snapshot) {
	enrichProcesses(ctx, snap)
	enrichConnections(ctx, snap)
	enrichUsers(ctx, snap)
	snap.Anomalies = detectAnomalies(snap.Processes, snap.NetworkFlows)
}

func enrichProcesses(ctx context.Context, snap *Snapshot) {
	if err := ctx.Err(); err != nil {
		return
	}
	procListMu.Lock()
	if procList != nil && time.Since(procListAt) < processListTTL {
		cached := append([]Process(nil), procList...)
		procListMu.Unlock()
		snap.Processes = cached
		return
	}
	procListMu.Unlock()
	processes, err := process.Processes()
	if err != nil {
		return
	}
	now := time.Now()
	out := make([]Process, 0, len(processes))
	for _, p := range processes {
		meta, ok := cachedProcessMeta(p.Pid, now)
		if !ok {
			name, nameErr := p.Name()
			if nameErr != nil || name == "" {
				continue
			}
			ppid, _ := p.Ppid()
			exe, _ := p.Exe()
			username, _ := p.Username()
			meta = processMeta{
				name: name, path: exe, user: username, ppid: int32(ppid),
				at: now,
			}
			storeProcessMeta(p.Pid, meta)
			cpuPercent, _ := p.CPUPercent()
			memoryPercent, _ := p.MemoryPercent()
			out = append(out, Process{
				Name: meta.name, PID: int(p.Pid), ParentPID: int(ppid),
				Path: meta.path, User: meta.user,
				CPUPercent:    round1(cpuPercent),
				MemoryPercent: round1(float64(memoryPercent)),
			})
			continue
		}
		cpuPercent, _ := p.CPUPercent()
		memoryPercent, _ := p.MemoryPercent()
		out = append(out, Process{
			Name: meta.name, PID: int(p.Pid), ParentPID: int(meta.ppid),
			Path: meta.path, User: meta.user,
			CPUPercent:    round1(cpuPercent),
			MemoryPercent: round1(float64(memoryPercent)),
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].CPUPercent > out[j].CPUPercent
	})
	if len(out) > 25 {
		out = out[:25]
	}
	snap.Processes = out
	procListMu.Lock()
	procList = append([]Process(nil), out...)
	procListAt = time.Now()
	procListMu.Unlock()
}

func enrichConnections(ctx context.Context, snap *Snapshot) {
	connections, err := gonet.ConnectionsWithContext(ctx, "inet")
	if err != nil {
		return
	}
	snap.ActiveConnections = len(connections)
	flows := make([]Flow, 0, len(connections))
	for _, conn := range connections {
		if conn.Status != "ESTABLISHED" || conn.Raddr.IP == "" {
			continue
		}
		flow := Flow{
			LocalAddr:  net.JoinHostPort(conn.Laddr.IP, strconv.Itoa(int(conn.Laddr.Port))),
			RemoteAddr: net.JoinHostPort(conn.Raddr.IP, strconv.Itoa(int(conn.Raddr.Port))),
			PID:        int(conn.Pid),
			Status:     conn.Status,
		}
		flows = append(flows, flow)
		if len(flows) >= 50 {
			break
		}
	}
	snap.NetworkFlows = flows
}

func enrichUsers(ctx context.Context, snap *Snapshot) {
	usersMu.Lock()
	if time.Since(usersAt) < usersCacheTTL && usersCache != nil {
		cached := append([]User(nil), usersCache...)
		usersMu.Unlock()
		snap.Users = cached
		return
	}
	usersMu.Unlock()
	users, err := host.UsersWithContext(ctx)
	if err != nil {
		return
	}
	out := make([]User, 0, len(users))
	for _, user := range users {
		terminal := user.Terminal
		if terminal == "" {
			terminal = "unknown"
		}
		hostName := user.Host
		if hostName == "" {
			hostName = "localhost"
		}
		out = append(out, User{
			Name:     user.User,
			Terminal: terminal,
			Host:     hostName,
			Started:  int64(user.Started),
		})
	}
	snap.Users = out
	usersMu.Lock()
	usersCache = append([]User(nil), out...)
	usersAt = time.Now()
	usersMu.Unlock()
}

func detectAnomalies(processes []Process, flows []Flow) []any {
	anomalies := make([]any, 0)
	for _, p := range processes {
		name := strings.ToLower(p.Name)
		if (name == "certutil.exe" || name == "bitsadmin.exe" || name == "powershell.exe") && p.MemoryPercent > 5 {
			anomalies = append(anomalies, map[string]any{
				"type": "SUSPICIOUS_LOLBIN_MEMORY", "process": p.Name,
				"pid": p.PID, "memory_percent": p.MemoryPercent,
			})
		}
		if p.CPUPercent > 80 {
			for _, flow := range flows {
				if flow.PID != p.PID {
					continue
				}
				if hasMinerPort(flow.RemoteAddr) {
					anomalies = append(anomalies, map[string]any{
						"type": "POSSIBLE_CRYPTOMINER", "process": p.Name,
						"pid": p.PID, "endpoint": flow.RemoteAddr,
						"cpu_percent": p.CPUPercent,
					})
					break
				}
			}
		}
	}

	destinations := make(map[string]int)
	owners := make(map[string]map[string]int)
	for _, flow := range flows {
		ip := remoteIP(flow.RemoteAddr)
		if ip == "" {
			continue
		}
		destinations[ip]++
		if owners[ip] == nil {
			owners[ip] = make(map[string]int)
		}
		for _, p := range processes {
			if p.PID == flow.PID {
				owners[ip][p.Name]++
				break
			}
		}
	}
	for ip, count := range destinations {
		parsed := net.ParseIP(ip)
		if count < 10 || parsed == nil || parsed.IsLoopback() || parsed.IsPrivate() {
			continue
		}
		processOwners := make([]map[string]any, 0, len(owners[ip]))
		for name, connections := range owners[ip] {
			processOwners = append(processOwners, map[string]any{"name": name, "connections": connections})
		}
		sort.SliceStable(processOwners, func(i, j int) bool {
			return processOwners[i]["connections"].(int) > processOwners[j]["connections"].(int)
		})
		if len(processOwners) > 5 {
			processOwners = processOwners[:5]
		}
		anomalies = append(anomalies, map[string]any{
			"type": "HIGH_CONNECTION_COUNT_TO_IP", "ip": ip,
			"connection_count": count, "processes": processOwners,
		})
	}
	return anomalies
}

func hasMinerPort(remote string) bool {
	for _, suffix := range []string{":3333", ":4444", ":14444", ":14433"} {
		if strings.HasSuffix(remote, suffix) {
			return true
		}
	}
	return false
}

func remoteIP(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return ""
	}
	return host
}
