// proxea-bench is a self-contained benchmark harness for proxea-edge.
// It provides the target backend, a bare reverse proxy comparator, a
// closed-loop HTTP load generator, and an orchestrator that runs the
// matrix documented in BENCHMARKS.md.
package main

import (
	"flag"
	"fmt"
	"os"
)

const benchVersion = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "backend":
		err = runBackendCmd(os.Args[2:])
	case "bare-proxy":
		err = runBareProxyCmd(os.Args[2:])
	case "load":
		err = runLoadCmd(os.Args[2:])
	case "run":
		err = runBenchCmd(os.Args[2:])
	case "version", "-version", "--version":
		fmt.Println("proxea-bench " + benchVersion)
	case "help", "-help", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err != nil {
		if err != flag.ErrHelp {
			fmt.Fprintf(os.Stderr, "%s: %v\n", os.Args[1], err)
		}
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `proxea-bench — reproducible proxea-edge benchmark harness

Usage:
  proxea-bench backend   [-listen addr] [-body-bytes n]
  proxea-bench bare-proxy [-listen addr] [-backend url]
  proxea-bench load      -url url [-connections n] [-duration d] [-warmup d]
  proxea-bench run       -edge-binary path [-connections n] [-duration d] [-runs n] [-proxy-cooldown d]
  proxea-bench version

The run subcommand is the reproducible benchmark matrix. It must be run
with access to the repository root; relative paths are resolved against it.
`)
}
