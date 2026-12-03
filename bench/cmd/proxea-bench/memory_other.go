//go:build !windows && !linux

package main

import "fmt"

func processRSSBytes(pid int) (uint64, error) {
	return 0, fmt.Errorf("process memory sampling is not implemented on this platform")
}
