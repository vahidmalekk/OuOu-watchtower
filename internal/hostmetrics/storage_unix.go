//go:build linux || darwin

package hostmetrics

import (
	"errors"
	"syscall"
)

func readStorage(path string) (Storage, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return Storage{}, err
	}
	bs := uint64(st.Bsize)
	total, free, avail := uint64(st.Blocks)*bs, uint64(st.Bfree)*bs, uint64(st.Bavail)*bs
	if total == 0 || free > total {
		return Storage{}, errors.New("the filesystem reports no size")
	}
	used := total - free
	out := Storage{TotalBytes: total, UsedBytes: used, AvailableBytes: avail}
	if used+avail > 0 {
		out.UsedPercent = clampPercent(100 * float64(used) / float64(used+avail))
	}
	return out, nil
}
