package worker

import "testing"

func TestAutoSlots(t *testing.T) {
	const MiB = 1 << 20
	cases := []struct {
		cpus float64
		mem  int64
		want int
	}{
		{1, 768 * MiB, 1},   // the shared development host's worker limit
		{0.5, 256 * MiB, 1}, // never zero
		{2, 512 * MiB, 1},   // memory, not cores, is the limit
		{2, 4096 * MiB, 2},
		{8, 2048 * MiB, 5},
		{8, 16384 * MiB, 8},
		{64, 262144 * MiB, 16}, // capped per process; scale out with more workers
		{4, 0, 4},              // no memory limit known
		{1.5, 4096 * MiB, 2},
	}
	for _, c := range cases {
		if got := AutoSlots(c.cpus, c.mem); got != c.want {
			t.Errorf("AutoSlots(%v, %d MiB) = %d, want %d", c.cpus, c.mem/MiB, got, c.want)
		}
	}
}
