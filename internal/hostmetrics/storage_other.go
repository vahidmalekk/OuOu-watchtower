//go:build !linux && !darwin

package hostmetrics

import "errors"

func readStorage(string) (Storage, error) {
	return Storage{}, errors.New("not supported on this operating system")
}
