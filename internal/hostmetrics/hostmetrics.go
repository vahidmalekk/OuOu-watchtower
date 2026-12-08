// Package hostmetrics samples the resource use of the machine this process runs on: processor,
// memory, the filesystem that holds the data, and disk input/output.
//
// Everything is read from the kernel's own counters (/proc, /sys/block and statfs). Inside a container
// these files describe the whole host, not the container, which is what the overview wants to show.
// Nothing is estimated: a figure that cannot be read is reported as unavailable.
package hostmetrics

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CPU is processor use over the last sampling interval.
type CPU struct {
	Cores         int     `json:"cores"`
	UsedPercent   float64 `json:"used_percent"`
	IOWaitPercent float64 `json:"iowait_percent"`
	Load1         float64 `json:"load_1m"`
	Load5         float64 `json:"load_5m"`
	Load15        float64 `json:"load_15m"`
}

// Memory is physical memory. Used = total − available, the kernel's own estimate of what is free
// for new work (page cache that can be dropped does not count as used).
type Memory struct {
	TotalBytes     uint64  `json:"total_bytes"`
	UsedBytes      uint64  `json:"used_bytes"`
	AvailableBytes uint64  `json:"available_bytes"`
	UsedPercent    float64 `json:"used_percent"`
	SwapTotalBytes uint64  `json:"swap_total_bytes"`
	SwapUsedBytes  uint64  `json:"swap_used_bytes"`
}

// Storage is one filesystem. UsedPercent is used / (used + available to unprivileged users), as df prints it.
type Storage struct {
	TotalBytes     uint64  `json:"total_bytes"`
	UsedBytes      uint64  `json:"used_bytes"`
	AvailableBytes uint64  `json:"available_bytes"`
	UsedPercent    float64 `json:"used_percent"`
}

// DiskIO is the activity of the physical disks over the last sampling interval. Rates are summed over
// the disks; BusyPercent is the share of the interval in which the busiest disk had work in flight.
type DiskIO struct {
	Devices          []string `json:"devices"`
	ReadBytesPerSec  float64  `json:"read_bytes_per_second"`
	WriteBytesPerSec float64  `json:"write_bytes_per_second"`
	ReadOpsPerSec    float64  `json:"read_ops_per_second"`
	WriteOpsPerSec   float64  `json:"write_ops_per_second"`
	BusyPercent      float64  `json:"busy_percent"`
}

// Snapshot is the latest measurement. A nil section could not be read; Problems says why.
type Snapshot struct {
	Available       bool       `json:"available"`
	SampledAt       *time.Time `json:"sampled_at"`
	IntervalSeconds float64    `json:"interval_seconds"`
	CPU             *CPU       `json:"cpu"`
	Memory          *Memory    `json:"memory"`
	Storage         *Storage   `json:"storage"`
	DiskIO          *DiskIO    `json:"disk_io"`
	Problems        []string   `json:"problems"`
}

// Sampler reads the counters on a fixed interval and keeps the latest snapshot.
type Sampler struct {
	// ProcRoot and SysRoot default to /proc and /sys; StoragePath to /. Interval defaults to 5 s.
	ProcRoot    string
	SysRoot     string
	StoragePath string
	Interval    time.Duration

	mu   sync.RWMutex
	snap Snapshot
	prev *counters
}

type cpuTimes struct{ total, idle, iowait uint64 }

type diskCounters struct{ readOps, readSectors, writeOps, writeSectors, busyMs uint64 }

type counters struct {
	at    time.Time
	cpu   *cpuTimes
	disks map[string]diskCounters
}

// Snapshot returns the latest measurement. It is safe on a nil Sampler, which reports "unavailable".
func (s *Sampler) Snapshot() Snapshot {
	if s == nil {
		return Snapshot{Problems: []string{"host metrics are not collected by this process"}}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := s.snap
	if out.Problems == nil {
		out.Problems = []string{}
	}
	return out
}

// Run samples until ctx is cancelled. The second sample follows the first after one second so that
// rates are available almost immediately after start.
func (s *Sampler) Run(ctx context.Context) {
	interval := s.Interval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	s.Sample(time.Now())
	select {
	case <-ctx.Done():
		return
	case <-time.After(time.Second):
	}
	s.Sample(time.Now())
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.Sample(now)
		}
	}
}

// Sample takes one measurement at the given time. Exported so tests can drive the clock.
func (s *Sampler) Sample(now time.Time) {
	proc, sys, path := s.ProcRoot, s.SysRoot, s.StoragePath
	if proc == "" {
		proc = "/proc"
	}
	if sys == "" {
		sys = "/sys"
	}
	if path == "" {
		path = "/"
	}
	var problems []string
	note := func(what string, err error) {
		if err != nil {
			problems = append(problems, what+": "+err.Error())
		}
	}
	cur := &counters{at: now}
	snap := Snapshot{SampledAt: &now}

	times, cores, err := readCPU(filepath.Join(proc, "stat"))
	note("processor", err)
	if err == nil {
		cur.cpu = &times
	}
	load, loadErr := readLoad(filepath.Join(proc, "loadavg"))
	note("load average", loadErr)

	if mem, err := readMemory(filepath.Join(proc, "meminfo")); err != nil {
		note("memory", err)
	} else {
		snap.Memory = &mem
	}
	if st, err := readStorage(path); err != nil {
		note("storage", err)
	} else {
		snap.Storage = &st
	}
	disks, err := readDisks(filepath.Join(proc, "diskstats"), filepath.Join(sys, "block"))
	note("disk activity", err)
	if err == nil {
		cur.disks = disks
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.prev
	s.prev = cur
	if prev != nil {
		dt := now.Sub(prev.at).Seconds()
		if dt > 0 {
			snap.IntervalSeconds = dt
			// A counter that went backwards (reboot of the counters, device replaced) yields no figure
			// for this interval rather than a wrong one.
			if cur.cpu != nil && prev.cpu != nil && cur.cpu.total > prev.cpu.total &&
				cur.cpu.idle >= prev.cpu.idle && cur.cpu.iowait >= prev.cpu.iowait {
				total := float64(cur.cpu.total - prev.cpu.total)
				idle := float64(cur.cpu.idle - prev.cpu.idle)
				c := CPU{Cores: cores, UsedPercent: clampPercent(100 * (total - idle) / total),
					IOWaitPercent: clampPercent(100 * float64(cur.cpu.iowait-prev.cpu.iowait) / total)}
				if loadErr == nil {
					c.Load1, c.Load5, c.Load15 = load[0], load[1], load[2]
				}
				snap.CPU = &c
			}
			if cur.disks != nil && prev.disks != nil {
				snap.DiskIO = diskRates(prev.disks, cur.disks, dt)
			}
		}
	}
	snap.Problems = problems
	snap.Available = snap.CPU != nil || snap.Memory != nil || snap.Storage != nil || snap.DiskIO != nil
	s.snap = snap
}

func diskRates(prev, cur map[string]diskCounters, dt float64) *DiskIO {
	out := &DiskIO{Devices: []string{}}
	for name, c := range cur {
		p, ok := prev[name]
		if !ok || c.readOps < p.readOps || c.writeOps < p.writeOps || c.readSectors < p.readSectors ||
			c.writeSectors < p.writeSectors || c.busyMs < p.busyMs {
			continue
		}
		out.Devices = append(out.Devices, name)
		// /proc/diskstats counts 512-byte sectors whatever the device's real sector size is.
		out.ReadBytesPerSec += float64(c.readSectors-p.readSectors) * 512 / dt
		out.WriteBytesPerSec += float64(c.writeSectors-p.writeSectors) * 512 / dt
		out.ReadOpsPerSec += float64(c.readOps-p.readOps) / dt
		out.WriteOpsPerSec += float64(c.writeOps-p.writeOps) / dt
		if busy := clampPercent(float64(c.busyMs-p.busyMs) / (dt * 1000) * 100); busy > out.BusyPercent {
			out.BusyPercent = busy
		}
	}
	if len(out.Devices) == 0 {
		return nil
	}
	sortStrings(out.Devices)
	return out
}

func clampPercent(v float64) float64 {
	switch {
	case v < 0 || v != v:
		return 0
	case v > 100:
		return 100
	}
	return v
}

func sortStrings(a []string) {
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && a[j] < a[j-1]; j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}

// readLines returns the lines of a small kernel file. The files read here are a few kilobytes; the
// limit only guards against being pointed at something else.
func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		lines = append(lines, sc.Text())
		if len(lines) > 20000 {
			return nil, errors.New("file is unexpectedly long")
		}
	}
	return lines, sc.Err()
}

// readCPU parses the aggregate "cpu" line of /proc/stat and counts the per-processor lines.
func readCPU(path string) (cpuTimes, int, error) {
	lines, err := readLines(path)
	if err != nil {
		return cpuTimes{}, 0, err
	}
	var t cpuTimes
	found, cores := false, 0
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) == 0 || !strings.HasPrefix(f[0], "cpu") {
			continue
		}
		if f[0] != "cpu" {
			if _, err := strconv.Atoi(f[0][3:]); err == nil {
				cores++
			}
			continue
		}
		// user nice system idle iowait irq softirq steal [guest guest_nice]; guest time is already in user.
		if len(f) < 5 {
			return cpuTimes{}, 0, errors.New("unexpected format of the cpu line")
		}
		vals := f[1:]
		if len(vals) > 8 {
			vals = vals[:8]
		}
		for i, v := range vals {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return cpuTimes{}, 0, fmt.Errorf("cpu line: %w", err)
			}
			t.total += n
			switch i {
			case 3:
				t.idle += n
			case 4:
				t.idle += n
				t.iowait = n
			}
		}
		found = true
	}
	if !found {
		return cpuTimes{}, 0, errors.New("no cpu line")
	}
	return t, cores, nil
}

func readLoad(path string) ([3]float64, error) {
	var out [3]float64
	lines, err := readLines(path)
	if err != nil {
		return out, err
	}
	if len(lines) == 0 {
		return out, errors.New("empty")
	}
	f := strings.Fields(lines[0])
	if len(f) < 3 {
		return out, errors.New("unexpected format")
	}
	for i := range out {
		if out[i], err = strconv.ParseFloat(f[i], 64); err != nil {
			return out, err
		}
	}
	return out, nil
}

func readMemory(path string) (Memory, error) {
	lines, err := readLines(path)
	if err != nil {
		return Memory{}, err
	}
	kb := map[string]uint64{}
	for _, line := range lines {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		if n, err := strconv.ParseUint(f[0], 10, 64); err == nil {
			kb[key] = n
		}
	}
	total, okT := kb["MemTotal"]
	avail, okA := kb["MemAvailable"]
	if !okT || !okA || total == 0 {
		return Memory{}, errors.New("MemTotal or MemAvailable is missing")
	}
	if avail > total {
		avail = total
	}
	m := Memory{TotalBytes: total << 10, AvailableBytes: avail << 10, UsedBytes: (total - avail) << 10,
		UsedPercent: clampPercent(100 * float64(total-avail) / float64(total)), SwapTotalBytes: kb["SwapTotal"] << 10}
	if kb["SwapTotal"] >= kb["SwapFree"] {
		m.SwapUsedBytes = (kb["SwapTotal"] - kb["SwapFree"]) << 10
	}
	return m, nil
}

var partitionSuffix = regexp.MustCompile(`^p?[0-9]+$`)

// virtualDisk reports block devices that are not storage hardware.
func virtualDisk(name string) bool {
	for _, p := range []string{"loop", "ram", "zram", "nbd", "sr", "fd"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// readDisks returns the counters of whole physical disks. Partitions are left out (their activity is
// already in the disk's own line) and so are devices stacked on others (device-mapper, software RAID),
// whose activity is already counted on the disks below them.
func readDisks(statsPath, sysBlock string) (map[string]diskCounters, error) {
	lines, err := readLines(statsPath)
	if err != nil {
		return nil, err
	}
	all := map[string]diskCounters{}
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 13 {
			continue
		}
		var n [10]uint64
		bad := false
		for i := range n {
			if n[i], err = strconv.ParseUint(f[3+i], 10, 64); err != nil {
				bad = true
				break
			}
		}
		if bad {
			continue
		}
		// reads, merged, sectors, ms | writes, merged, sectors, ms | in flight | ms doing I/O
		all[f[2]] = diskCounters{readOps: n[0], readSectors: n[2], writeOps: n[4], writeSectors: n[6], busyMs: n[9]}
	}
	whole := map[string]bool{}
	if entries, err := os.ReadDir(sysBlock); err == nil && len(entries) > 0 {
		for _, e := range entries {
			name := e.Name()
			if slaves, err := os.ReadDir(filepath.Join(sysBlock, name, "slaves")); err == nil && len(slaves) > 0 {
				continue
			}
			whole[name] = true
		}
	} else {
		// No /sys: recognise partitions by name (sda1, nvme0n1p2) and stacked devices by prefix.
		for name := range all {
			if strings.HasPrefix(name, "dm-") || strings.HasPrefix(name, "md") {
				continue
			}
			part := false
			for other := range all {
				if other != name && strings.HasPrefix(name, other) && partitionSuffix.MatchString(name[len(other):]) {
					part = true
					break
				}
			}
			if !part {
				whole[name] = true
			}
		}
	}
	out := map[string]diskCounters{}
	for name, c := range all {
		if whole[name] && !virtualDisk(name) {
			out[name] = c
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no physical disk found")
	}
	return out, nil
}
