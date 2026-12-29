// Command dnsdist-yamlify checks and converts PowerDNS dnsdist Lua configs to YAML 2.x.
package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/dmachard/dnsdist-yamlify/internal/yamlify"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run dispatches CLI subcommands and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		fmt.Fprintln(stderr, "usage: dnsdist-yamlify <convert|check|verify> [args]")
		return 2
	}
	switch args[0] {
	case "convert":
		return runConvert(args[1:], stdout, stderr)
	case "check":
		return runCheck(args[1:], stdout, stderr)
	case "verify":
		return runVerify(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command: %s\nusage: dnsdist-yamlify <convert|check|verify> [args]\n", args[0])
		return 2
	}
}

// runConvert translates a Lua file/URL to YAML (and companion .lua when hybrid output is needed).
func runConvert(args []string, stdout, stderr io.Writer) int {
	var inPath, outPath string
	for i := 0; i < len(args); i++ {
		if args[i] == "-o" || args[i] == "--output" {
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "error: -o requires a path")
				return 2
			}
			outPath = args[i+1]
			i++
		} else if !strings.HasPrefix(args[i], "-") {
			inPath = args[i]
		}
	}
	if inPath == "" {
		fmt.Fprintln(stderr, "usage: dnsdist-yamlify convert <config.lua|url> [-o config.yml]")
		return 2
	}
	schema, err := yamlify.LoadSchema()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	res, err := yamlify.ConvertFile(inPath, schema)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	var warnings []yamlify.StatementResult
	for _, iss := range res.Report.Issues {
		if iss.Reason == "Custom Lua function" {
			continue
		}
		warnings = append(warnings, iss)
	}
	if len(warnings) > 0 {
		fmt.Fprintf(stderr, "warning: status=%s (%d%% YAML compatible)\n", res.Report.Status, res.Report.CompatibilityPct)
		for _, iss := range warnings {
			fmt.Fprintf(stderr, "  - [%s] %s (line %d)\n", iss.Level, iss.Reason, iss.Line)
		}
	}
	if outPath != "" {
		if err := os.WriteFile(outPath, []byte(res.YAML), 0o644); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if res.RemainingLua != "" {
			luaOut := strings.TrimSuffix(outPath, ".yml") + ".lua"
			if err := os.WriteFile(luaOut, []byte(res.RemainingLua), 0o644); err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			fmt.Fprintf(stdout, "Wrote %s + %s (hybrid: dnsdist auto-loads .lua before .yml)\n", outPath, luaOut)
			return 0
		}
		fmt.Fprintf(stdout, "Wrote %s (status: %s, compatibility: %d%%)\n", outPath, res.Report.Status, res.Report.CompatibilityPct)
		return 0
	}
	fmt.Fprint(stdout, res.YAML)
	if res.RemainingLua != "" {
		fmt.Fprintf(stdout, "\n# --- remaining Lua (save alongside .yml as same-name .lua) ---\n%s", res.RemainingLua)
	}
	return 0
}

// runCheck prints the YAML compatibility report for a Lua file or URL.
func runCheck(args []string, stdout, stderr io.Writer) int {
	var inPath string
	verbose := false
	for _, a := range args {
		if a == "-v" || a == "--verbose" {
			verbose = true
		} else if !strings.HasPrefix(a, "-") {
			inPath = a
		}
	}
	if inPath == "" {
		fmt.Fprintln(stderr, "usage: dnsdist-yamlify check [-v] <config.lua|url>")
		return 2
	}
	schema, err := yamlify.LoadSchema()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	res, err := yamlify.ConvertFile(inPath, schema)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	fmt.Fprint(stdout, res.Report.FormatText())
	if verbose {
		fmt.Fprintln(stdout, "\nStatement breakdown:")
		for _, st := range res.Report.Statements {
			reason := ""
			if st.Reason != "" {
				reason = " — " + st.Reason
			}
			fmt.Fprintf(stdout, "  line %3d | %-11s | %-11s | %s%s\n", st.Line, st.Level, st.Kind, st.Name, reason)
		}
	}
	return 0
}

// runVerify compares live dnsdist runtime state between the original Lua config and converted YAML.
func runVerify(args []string, stdout, stderr io.Writer) int {
	var inPath, dnsdistBin string
	for i := 0; i < len(args); i++ {
		if args[i] == "--dnsdist-bin" {
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "error: --dnsdist-bin requires a path")
				return 2
			}
			dnsdistBin = args[i+1]
			i++
		} else if !strings.HasPrefix(args[i], "-") {
			inPath = args[i]
		}
	}
	if inPath == "" {
		fmt.Fprintln(stderr, "usage: dnsdist-yamlify verify <config.lua|url> [--dnsdist-bin /path/to/dnsdist]")
		return 2
	}
	schema, err := yamlify.LoadSchema()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	res, err := yamlify.VerifyFile(inPath, dnsdistBin, schema)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	fmt.Fprint(stdout, res.FormatText())
	if !res.Match {
		return 1
	}
	return 0
}
