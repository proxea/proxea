//go:build linux

package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// processRSSBytes reads resident pages from /proc/<pid>/statm. This is the
// same RSS basis commonly reported by ps/top, avoiding a dependency on
// external commands and keeping the sampler cheap enough to run during load.
func processRSSBytes(pid int) (uint64, error) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/statm", pid))
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 2 {
		return 0, fmt.Errorf("short /proc/%d/statm", pid)
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse /proc/%d/statm rss: %w", pid, err)
	}
	return pages * uint64(os.Getpagesize()), nil
}
