# dnsdist-yamlify

Go CLI to convert **PowerDNS dnsdist** Lua configurations to the native **YAML 2.x** format, driven by official PowerDNS schema definitions.

**Online converter (100% client-side WebAssembly):** https://dmachard.github.io/dnsdist-yamlify/

## Why?

- **Private by design**: runs 100% locally , keys, passwords, and internal IPs never leave your machine.
- **No LLM required**: Lua AST parser (`gopher-lua/parse`, no regex) backed by metadata extracted directly from PowerDNS's official YAML definitions (`dnsdist-*-definitions.yml`).
- **Native hybrid mode**: when a config contains custom Lua helpers or runtime scripts, `dnsdist-yamlify` automatically generates both `dnsdist.yml` and the companion `dnsdist.lua` file auto-loaded by `dnsdist 2.x`.

> [!WARNING]
> In hybrid mode, `dnsdist 2.x` auto-loads the companion `.lua` file **before** `.yml`, so any `addAction(...)` / `addResponseAction(...)` rule kept in `.lua` runs before the rules in `.yml`. Always run `dnsdist-yamlify verify` before deploying a converted config — if it reports `PASS`, the YAML + `.lua` pair loads the exact same state in `dnsdist`.

## CLI Usage

```bash
# Check YAML compatibility (local file or GitHub/HTTP URL)
./dnsdist-yamlify check config.lua

# Convert Lua to YAML (automatically writes companion .lua alongside .yml if needed)
./dnsdist-yamlify convert config.lua -o dnsdist.yml

# Verify conversion against a local dnsdist binary (compares servers, rules, and ACLs)
./dnsdist-yamlify verify config.lua

# Specify a custom dnsdist binary path if not in $PATH
./dnsdist-yamlify verify config.lua --dnsdist-bin /usr/sbin/dnsdist
```

Example output (`check`):

```text
dnsdist-yamlify compatibility report

File: routing_decode_ecs.lua
dnsdist version: 2.x

Statements analyzed:        9
Supported:                  7
Partially supported:        1
Unsupported:                1

Compatibility:            77%
Status: PARTIAL

Unsupported / partial features:
  - [UNSUPPORTED] Dynamic execution (line 11): dofile("/etc/dnsdist/lib/decode_ecs.lua")
  - [PARTIAL] Lua callback selector LuaRule() (line 16): addAction(LuaRule(ECSOptionRule(listNmg)), PoolAction("quadd...
```

Example output (`verify`):

```text
PASS: converted YAML matches original Lua runtime state (compatibility: 77%)
  - acl:            1 checked
      [0] 0.0.0.0/0
  - servers:        2 checked
      [0] 1.1.1.1:53 (pools: default, weight: 1, order: 1)
      [1] 9.9.9.9:53 (pools: quaddns, weight: 1, order: 1)
  - rules:          2 checked
      [0] "ecs rule" Lua script -> to pool quaddns
      [1] "default rule" All -> to pool default
  - response-rules: 0 checked
```

## Docker Usage

Run all commands without installing Go or `dnsdist` locally (the image bundles `dnsdist 2.1.0`):

```bash
# Check YAML compatibility
docker compose run --rm dev dnsdist-yamlify check config.lua

# Convert Lua to YAML
docker compose run --rm dev dnsdist-yamlify convert config.lua -o dnsdist.yml

# Verify conversion against bundled dnsdist 2.1.0
docker compose run --rm dev dnsdist-yamlify verify config.lua
```

## Lua-only in dnsdist 2.x

These directives have no YAML equivalent in `dnsdist 2.x` and are automatically kept in the companion `.lua` file:
- Custom metrics: `declareMetric`, `incMetric`, `decMetric`, `setMetric` (`metrics` only supports `carbon` in YAML)
- File-based ACLs: `setACLFromFile`
- DNSCrypt certificate generation: `generateDNSCryptCertificate`, `generateDNSCryptProviderKeys`
- Dynamic BPF helpers: `newDynBPFFilter`, `registerDynBPFFilter`, `addBPFFilterDynBlocks`
- Runtime hooks: `addMaintenanceCallback`, `addExitCallback`, `addServerStateChangeCallback`, `registerWebHandler`, `setTicketsKeyAddedHook`
- Dynamic Lua constructs: `dofile`, `require`, `for`/`if` blocks, `io.popen`, `os.time`, and callbacks referencing `TimedIPSetRule`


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
