// Command prepare edits a private copy of the pinned wireguard-go module
// source for the cross-check (tools/xcheck/README.md). run.sh makes the
// copy from the module cache after `go mod download` has verified it
// against go.sum; the module cache itself is never modified.
//
// It changes wireguard-go only where randomness and the clock enter the
// handshake: three exact one-line substitutions, each required to match
// exactly once. A version bump that moves them fails here instead of
// silently testing something else. It also adds two hook files and the
// test file.
package main

import (
	"embed"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

//go:embed files/*.go.in
var files embed.FS

type substitution struct {
	file, old, new string
}

var substitutions = []substitution{
	{"device/noise-helpers.go",
		"\t_, err = rand.Read(sk[:])\n",
		"\t_, err = styxXcheckRead(&styxXcheckEphemerals, sk[:], rand.Read)\n"},
	{"device/indextable.go",
		"\t_, err := rand.Read(integer[:])\n",
		"\t_, err := styxXcheckRead(&styxXcheckIndices, integer[:], rand.Read)\n"},
	{"tai64n/tai64n.go",
		"\treturn stamp(time.Now())\n",
		"\treturn stamp(styxXcheckNow())\n"},
}

var added = map[string]string{
	"device/zz_styx_xcheck_hooks.go": "files/device_hooks.go.in",
	"tai64n/zz_styx_xcheck_hooks.go": "files/tai64n_hooks.go.in",
	"device/zz_styx_xcheck_test.go":  "files/xcheck_test.go.in",
}

func main() {
	dir := flag.String("dir", "", "writable copy of the wireguard-go module source")
	flag.Parse()
	if err := run(*dir); err != nil {
		fmt.Fprintln(os.Stderr, "prepare:", err)
		os.Exit(1)
	}
}

func run(dir string) error {
	if dir == "" {
		return fmt.Errorf("-dir is required")
	}
	if _, err := os.Stat(filepath.Join(dir, "device", "noise-protocol.go")); err != nil {
		return fmt.Errorf("%s does not look like wireguard-go: %w", dir, err)
	}
	for _, s := range substitutions {
		path := filepath.Join(dir, s.file)
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if n := strings.Count(string(src), s.old); n != 1 {
			return fmt.Errorf("%s: expected exactly one %q, found %d", s.file, s.old, n)
		}
		if err := os.WriteFile(path, []byte(strings.Replace(string(src), s.old, s.new, 1)), 0o644); err != nil {
			return err
		}
	}
	for rel, embedded := range added {
		content, err := files.ReadFile(embedded)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, rel), content, 0o644); err != nil {
			return err
		}
	}
	return nil
}
