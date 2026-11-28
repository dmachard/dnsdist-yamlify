// Command extract regenerates internal/yamlify/data/schema.json from PowerDNS dnsdist sources.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/dmachard/dnsdist-yamlify/internal/yamlify"
)

func main() {
	pdnsDir := flag.String("pdns-dir", "https://github.com/PowerDNS/pdns.git", "local pdns/dnsdistdist path or Git URL")
	ref := flag.String("ref", "", "optional Git branch or tag (e.g. dnsdist-2.1.0)")
	out := flag.String("o", "internal/yamlify/data/schema.json", "output schema JSON path")
	flag.Parse()

	schema, err := yamlify.ExtractSchemaFromSource(*pdnsDir, *ref)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	if err := schema.SaveJSON(*out); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Extracted %d selectors, %d actions, %d response actions, %d lua-name settings -> %s\n",
		len(schema.SelectorsByLua), len(schema.ActionsByLua), len(schema.ResponseActionsByLua), len(schema.SettingsByLua), *out)
}
