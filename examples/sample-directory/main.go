// Command sample-directory is a runnable example that builds a verified sample
// agent service directory and optionally writes trust.json and listings.json to disk.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/WillBeebe/forum"
)

func main() {
	var (
		outDir        string
		deterministic bool
	)
	flag.StringVar(&outDir, "out", "", "Optional directory to write trust.json and listings.json")
	flag.BoolVar(&deterministic, "deterministic", false, "Use fixed test-only seed keys for reproducible output")
	flag.Parse()

	now := time.Now().UTC().Truncate(time.Second)
	dataset, err := forum.BuildSampleDataset(now, deterministic)
	if err != nil {
		fmt.Fprintf(os.Stderr, "build sample dataset: %v\n", err)
		os.Exit(1)
	}

	if outDir != "" {
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "create output directory: %v\n", err)
			os.Exit(1)
		}
		if err := writeJSON(filepath.Join(outDir, "trust.json"), dataset.Trust); err != nil {
			fmt.Fprintf(os.Stderr, "write trust.json: %v\n", err)
			os.Exit(1)
		}
		if err := writeJSON(filepath.Join(outDir, "listings.json"), dataset.Directory); err != nil {
			fmt.Fprintf(os.Stderr, "write listings.json: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Wrote sample trust config and signed directory to %s\n", outDir)
		return
	}

	// When --out is omitted, emit the complete sample dataset JSON to stdout.
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(dataset); err != nil {
		fmt.Fprintf(os.Stderr, "encode sample dataset: %v\n", err)
		os.Exit(1)
	}
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}
