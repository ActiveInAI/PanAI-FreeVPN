// Read private configuration from stdin. No credentials or paths in diagnostics.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"panai/control/internal/priority"
)

func main() {
	if len(os.Args) == 4 && os.Args[1] == "batch" {
		if batch(os.Args[2], os.Args[3]) != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 2 || len(os.Args[1]) == 0 {
		os.Exit(2)
	}
	input, err := io.ReadAll(io.LimitReader(os.Stdin, 8<<20))
	if err != nil || len(input) >= 8<<20 {
		os.Exit(2)
	}
	var b []byte
	switch os.Args[1] {
	case "inbound":
		b, err = priority.Inbound(input)
	case "profile":
		var opts struct {
			Source json.RawMessage
			Ports  map[string]int
		}
		if json.Unmarshal(input, &opts) != nil {
			os.Exit(2)
		}
		b, err = priority.Compile(opts.Source, opts.Ports)
	default:
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "transport inventory refused")
		os.Exit(1)
	}
	if _, err = os.Stdout.Write(append(b, '\n')); err != nil {
		os.Exit(1)
	}
}
