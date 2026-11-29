package probes

import (
	"fmt"
	"net"
	"sync"
	"time"

	probing "github.com/prometheus-community/pro-bing"

	"github.com/sinaspooler/check-host/internal/proto"
)

// PingProbe measures ICMP latency. Unprivileged (UDP) ICMP is tried first;
// if the OS refuses (common on Windows without elevation), it falls back to
// timing TCP connects so donated nodes still produce usable latency data.
type PingProbe struct{}

func (PingProbe) Name() string { return proto.ProbePing }

func (PingProbe) Run(task proto.Task) (proto.ProbeData, error) {
	count := task.Count
	if count <= 0 || count > 10 {
		count = 4
	}
	timeout := timeoutOf(task, 15*time.Second)

	data, icmpErr := icmpPing(task.Target, count, timeout)
	if icmpErr == nil {
		data.Method = "icmp"
		return data, nil
	}
	data, tcpErr := tcpPing(task.Target, count, timeout)
	if tcpErr == nil {
		data.Method = "tcp-ping"
		return data, nil
	}
	return proto.ProbeData{}, fmt.Errorf("icmp: %v; tcp fallback: %v", icmpErr, tcpErr)
}

func icmpPing(target string, count int, timeout time.Duration) (proto.ProbeData, error) {
	pinger := probing.New(target)
	pinger.Count = count
	pinger.Timeout = timeout
	pinger.SetPrivileged(false) // unprivileged UDP ping where the OS allows it
	pinger.Interval = 200 * time.Millisecond

	if err := pinger.Run(); err != nil {
		return proto.ProbeData{}, err
	}
	stats := pinger.Statistics()
	if stats.PacketsRecv == 0 {
		return proto.ProbeData{}, fmt.Errorf("all %d packets lost", stats.PacketsSent)
	}
	return proto.ProbeData{
		Received: stats.PacketsRecv,
		Total:    stats.PacketsSent,
		MinMS:    ms(stats.MinRtt),
		AvgMS:    ms(stats.AvgRtt),
		MaxMS:    ms(stats.MaxRtt),
		IP:       stats.IPAddr.String(),
	}, nil
}

// tcpPing times successful TCP connects; RTT of a connect approximates latency.
func tcpPing(target string, count int, timeout time.Duration) (proto.ProbeData, error) {
	ports := []string{"443", "80"}
	var (
		mu      sync.Mutex
		times   []float64
		ip      string
		lastErr error
	)
	var wg sync.WaitGroup
	// one series per port, keep whichever produced at least one success
	for _, port := range ports {
		wg.Add(1)
		go func(port string) {
			defer wg.Done()
			for i := 0; i < count; i++ {
				start := time.Now()
				conn, err := net.DialTimeout("tcp", net.JoinHostPort(target, port), timeout/2)
				elapsed := ms(time.Since(start))
				if err != nil {
					lastErr = err
					continue
				}
				mu.Lock()
				times = append(times, elapsed)
				if ip == "" {
					ip = remoteHost(conn)
				}
				mu.Unlock()
				conn.Close()
				time.Sleep(200 * time.Millisecond)
			}
		}(port)
	}
	wg.Wait()

	if len(times) == 0 {
		return proto.ProbeData{}, lastErr
	}
	sum := 0.0
	min, max := times[0], times[0]
	for _, t := range times {
		sum += t
		if t < min {
			min = t
		}
		if t > max {
			max = t
		}
	}
	return proto.ProbeData{
		Received: len(times),
		Total:    count,
		MinMS:    min,
		AvgMS:    sum / float64(len(times)),
		MaxMS:    max,
		IP:       ip,
	}, nil
}
