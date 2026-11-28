# dnsdist-yamlify

Go CLI to convert **PowerDNS dnsdist** Lua configurations to the native **YAML 2.x** format, driven by official PowerDNS schema definitions.

**Online converter (100% client-side WebAssembly):** https://dmachard.github.io/dnsdist-yamlify/

## Why?

- **Private by design**: runs 100% locally , keys, passwords, and internal IPs never leave your machine.
- **No LLM required**: Lua AST parser (`gopher-lua/parse`, no regex) backed by metadata extracted directly from PowerDNS's official YAML definitions (`dnsdist-*-definitions.yml`).
- **Native hybrid mode**: when a config contains custom Lua helpers or runtime scripts, `dnsdist-yamlify` automatically generates both `dnsdist.yml` and the companion `dnsdist.lua` file auto-loaded by `dnsdist 2.x`.

## CLI Usage

```bash
# Check YAML compatibility (local file or GitHub/HTTP URL)
./dnsdist-yamlify check config.lua

# Convert Lua to YAML (automatically writes companion .lua alongside .yml if needed)
./dnsdist-yamlify convert config.lua -o dnsdist.yml
```

## Development (Makefile & Docker)

All tests and corpus validation run inside Docker (`powerdns/dnsdist-21:2.1.0` + Go):

```bash
make build-docker  # build ./dnsdist-yamlify inside Docker (no local Go required)
make wasm          # build static WebAssembly site into web/
make serve         # serve web/ locally at http://localhost:8080
make test          # run go test -race ./... inside Docker
make extract       # (dev) refresh schema.json from https://github.com/PowerDNS/pdns.git
make clean         # remove local binary
```
