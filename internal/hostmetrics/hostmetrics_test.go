package hostmetrics

import (
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Captured from the development host (2 processors, one virtio disk), then advanced by hand.
const (
	stat1 = "cpu  1000 0 500 8000 400 0 60 40 0 0\ncpu0 500 0 250 4000 200 0 30 20 0 0\ncpu1 500 0 250 4000 200 0 30 20 0 0\nintr 1\n"
	// +1000 ticks in total: 300 busy (user 200, system 80, softirq 20), 600 idle, 100 waiting for I/O.
	stat2 = "cpu  1200 0 580 8600 500 0 80 40 0 0\ncpu0 600 0 290 4300 250 0 40 20 0 0\ncpu1 600 0 290 4300 250 0 40 20 0 0\nintr 1\n"

	meminfo = "MemTotal:        4015820 kB\nMemFree:          800048 kB\nMemAvailable:    2689268 kB\nSwapTotal:       1048572 kB\nSwapFree:         524286 kB\n"

	disks1 = `   7       0 loop0 22 0 56 2 0 0 0 0 0 2 2 0 0 0 0 0 0
 253       0 vda 1000 10 80000 500 2000 20 160000 900 0 10000 1400 0 0 0 0 0 0
 253       1 vda1 400 0 39570 348 2 0 2 3 0 214 369 0 0 0 0 0 0
 253       3 vda3 600 10 40430 152 1998 20 159998 897 0 9786 1031 0 0 0 0 0 0
 252       0 dm-0 600 0 40430 152 1998 0 159998 897 0 9786 1031 0 0 0 0 0 0
`
	// In 10 s on vda: 100 reads of 2,000 sectors, 300 writes of 20,000 sectors, 2,500 ms busy.
	disks2 = `   7       0 loop0 22 0 56 2 0 0 0 0 0 2 2 0 0 0 0 0 0
 253       0 vda 1100 10 82000 500 2300 20 180000 900 0 12500 1400 0 0 0 0 0 0
 253       1 vda1 400 0 39570 348 2 0 2 3 0 214 369 0 0 0 0 0 0
 253       3 vda3 700 10 42430 152 2298 20 179998 897 0 12286 1031 0 0 0 0 0 0
 252       0 dm-0 700 0 42430 152 2298 0 179998 897 0 12286 1031 0 0 0 0 0 0
`
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func near(a, b float64) bool { return math.Abs(a-b) < 0.01 }

func fixture(t *testing.T, withSys bool) (*Sampler, string) {
	t.Helper()
	root := t.TempDir()
	proc, sys := filepath.Join(root, "proc"), filepath.Join(root, "sys")
	write(t, filepath.Join(proc, "stat"), stat1)
	write(t, filepath.Join(proc, "loadavg"), "1.04 1.08 2.16 3/585 23793\n")
	write(t, filepath.Join(proc, "meminfo"), meminfo)
	write(t, filepath.Join(proc, "diskstats"), disks1)
	if withSys {
		for _, d := range []string{"loop0", "vda", "dm-0"} {
			if err := os.MkdirAll(filepath.Join(sys, "block", d, "slaves"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		write(t, filepath.Join(sys, "block", "dm-0", "slaves", "vda3"), "")
	}
	return &Sampler{ProcRoot: proc, SysRoot: sys, StoragePath: root}, proc
}

func TestSamplerComputesRatesBetweenTwoSamples(t *testing.T) {
	for _, withSys := range []bool{true, false} {
		s, proc := fixture(t, withSys)
		start := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
		s.Sample(start)
		first := s.Snapshot()
		// One sample gives the absolute figures but no rate: those must be absent, not zero.
		if !first.Available || first.Memory == nil || first.Storage == nil || first.CPU != nil || first.DiskIO != nil {
			t.Fatalf("sys=%v first sample: %+v", withSys, first)
		}
		write(t, filepath.Join(proc, "stat"), stat2)
		write(t, filepath.Join(proc, "diskstats"), disks2)
		s.Sample(start.Add(10 * time.Second))
		got := s.Snapshot()
		if got.CPU == nil || got.DiskIO == nil || len(got.Problems) != 0 {
			t.Fatalf("sys=%v second sample: %+v", withSys, got)
		}
		if c := got.CPU; c.Cores != 2 || !near(c.UsedPercent, 30) || !near(c.IOWaitPercent, 10) || !near(c.Load1, 1.04) || !near(c.Load15, 2.16) {
			t.Errorf("sys=%v cpu: %+v", withSys, *c)
		}
		if m := got.Memory; m.TotalBytes != 4015820<<10 || m.AvailableBytes != 2689268<<10 || m.UsedBytes != (4015820-2689268)<<10 ||
			!near(m.UsedPercent, 33.03) || m.SwapUsedBytes != 524286<<10 {
			t.Errorf("sys=%v memory: %+v", withSys, *m)
		}
		// Only the whole disk counts: not its partitions, not the loop device, not the mapper device on top.
		d := got.DiskIO
		if len(d.Devices) != 1 || d.Devices[0] != "vda" {
			t.Fatalf("sys=%v devices: %v", withSys, d.Devices)
		}
		if !near(d.ReadBytesPerSec, 2000*512/10.0) || !near(d.WriteBytesPerSec, 20000*512/10.0) || !near(d.ReadOpsPerSec, 10) ||
			!near(d.WriteOpsPerSec, 30) || !near(d.BusyPercent, 25) || !near(got.IntervalSeconds, 10) {
			t.Errorf("sys=%v disk: %+v", withSys, *d)
		}
		if st := got.Storage; st.TotalBytes == 0 || st.UsedBytes > st.TotalBytes || st.UsedPercent < 0 || st.UsedPercent > 100 {
			t.Errorf("sys=%v storage: %+v", withSys, *st)
		}
	}
}

func TestCountersGoingBackwardsGiveNoFigure(t *testing.T) {
	s, proc := fixture(t, true)
	start := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	write(t, filepath.Join(proc, "stat"), stat2)
	write(t, filepath.Join(proc, "diskstats"), disks2)
	s.Sample(start)
	write(t, filepath.Join(proc, "stat"), stat1)
	write(t, filepath.Join(proc, "diskstats"), disks1)
	s.Sample(start.Add(5 * time.Second))
	if got := s.Snapshot(); got.CPU != nil || got.DiskIO != nil || got.Memory == nil {
		t.Errorf("a reset counter must not produce a rate: %+v", got)
	}
}

func TestUnreadableSourcesAreReportedNotInvented(t *testing.T) {
	root := t.TempDir()
	s := &Sampler{ProcRoot: filepath.Join(root, "none"), SysRoot: filepath.Join(root, "none"), StoragePath: filepath.Join(root, "missing")}
	s.Sample(time.Now())
	s.Sample(time.Now().Add(time.Second))
	got := s.Snapshot()
	if got.Available || got.CPU != nil || got.Memory != nil || got.Storage != nil || got.DiskIO != nil || len(got.Problems) < 4 {
		t.Errorf("nothing was readable: %+v", got)
	}
	var none *Sampler
	if n := none.Snapshot(); n.Available || len(n.Problems) != 1 {
		t.Errorf("nil sampler: %+v", n)
	}
	// Garbage in the files is an error, never a number.
	write(t, filepath.Join(root, "p", "stat"), "cpu  a b c d e\n")
	write(t, filepath.Join(root, "p", "meminfo"), "MemTotal: lots kB\n")
	if _, _, err := readCPU(filepath.Join(root, "p", "stat")); err == nil {
		t.Error("malformed cpu line accepted")
	}
	if _, err := readMemory(filepath.Join(root, "p", "meminfo")); err == nil {
		t.Error("malformed meminfo accepted")
	}
}
