//go:build js && wasm

// Command wasm exposes dnsdist-yamlify conversion to the browser via globalThis.dnsdistMigrate.
package main

import (
	"syscall/js"

	"github.com/dmachard/dnsdist-yamlify/internal/yamlify"
)

func main() {
	schema, err := yamlify.LoadSchema()
	if err != nil {
		panic(err)
	}

	js.Global().Set("dnsdistMigrate", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 {
			return map[string]any{"error": "missing lua source"}
		}
		res, err := yamlify.ConvertString(args[0].String(), "config.lua", schema)
		if err != nil {
			return map[string]any{"error": err.Error()}
		}
		return map[string]any{
			"yaml":          res.YAML,
			"lua":           res.RemainingLua,
			"status":        string(res.Report.Status),
			"compatibility": res.Report.CompatibilityPct,
			"report":        res.Report.FormatText(),
		}
	}))

	// Keep the Go WASM runtime alive to serve JS calls.
	select {}
}
