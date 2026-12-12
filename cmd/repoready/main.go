package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/NolanCotter/RepoReady/internal/audit"
	"github.com/NolanCotter/RepoReady/internal/output"
)

const version = "0.1.0"

func usage() {
	fmt.Fprintln(os.Stderr, "Usage: repoready <check|release-check|verify-assets|explain|init|list-checks|version> [options]")
}
func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	if cmd == "version" {
		fmt.Println(version)
		return
	}
	if cmd == "list-checks" {
		for _, c := range audit.Catalogue {
			fmt.Printf("%s\t%s\t%s\n", c.ID, c.Category, c.Summary)
		}
		return
	}
	if cmd == "explain" {
		if len(os.Args) != 3 {
			usage()
			os.Exit(2)
		}
		for _, c := range audit.Catalogue {
			if c.ID == os.Args[2] {
				fmt.Printf("%s: %s (%s)\n", c.ID, c.Summary, c.Category)
				return
			}
		}
		fmt.Fprintln(os.Stderr, "unknown check:", os.Args[2])
		os.Exit(2)
	}
	if cmd == "init" {
		initConfig()
		return
	}
	if cmd == "verify-assets" {
		if len(os.Args) != 3 {
			usage()
			os.Exit(2)
		}
		fs, err := audit.VerifyAssets(os.Args[2], "")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		r := audit.Result{Root: os.Args[2], Findings: fs}
		_ = output.Write(os.Stdout, "terminal", r)
		if blocking(fs) {
			os.Exit(1)
		}
		return
	}
	if cmd != "check" && cmd != "release-check" {
		usage()
		os.Exit(2)
	}
	f := flag.NewFlagSet(cmd, flag.ContinueOnError)
	profile := f.String("profile", "", "go, rust, node, or replayforge")
	format := f.String("format", "terminal", "terminal, json, markdown, or sarif")
	root := f.String("root", ".", "repository root")
	allow := f.Bool("allow-exec", false, "allow optional commands in an isolated environment")
	rel := f.String("version", "", "release version")
	if err := f.Parse(os.Args[2:]); err != nil {
		os.Exit(2)
	}
	if cmd == "release-check" && *rel == "" {
		fmt.Fprintln(os.Stderr, "release-check requires --version")
		os.Exit(2)
	}
	if !valid(*profile, *format) {
		fmt.Fprintln(os.Stderr, "invalid profile or format")
		os.Exit(2)
	}
	r, err := audit.Run(audit.Options{Root: *root, Profile: *profile, Version: *rel, AllowExec: *allow})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if err = output.Write(os.Stdout, *format, r); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if blocking(r.Findings) {
		os.Exit(1)
	}
}
func blocking(fs []audit.Finding) bool {
	for _, f := range fs {
		if f.Severity == audit.Error && !f.Suppressed {
			return true
		}
	}
	return false
}
func valid(p, form string) bool {
	if !strings.Contains(",go,rust,node,replayforge,", ","+p+",") {
		return false
	}
	return form == "terminal" || form == "json" || form == "markdown" || form == "sarif"
}
func initConfig() {
	p := "repoready.toml"
	if _, e := os.Stat(p); e == nil {
		fmt.Fprintln(os.Stderr, "repoready.toml already exists")
		os.Exit(2)
	}
	content := "expected_branch = \"main\"\ntag_prefix = \"v\"\nlarge_file_bytes = 10485760\n\n[suppressions]\n# \"check.id\" = \"written reason required\"\n"
	if e := os.WriteFile(filepath.Clean(p), []byte(content), 0644); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(2)
	}
}
