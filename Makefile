BINARY := dnsdist-yamlify

.PHONY: build-docker wasm serve image test extract clean

wasm:
	GOOS=js GOARCH=wasm go build -ldflags="-s -w" -o web/$(BINARY).wasm ./cmd/wasm
	@WASM_JS=$$(go env GOROOT)/lib/wasm/wasm_exec.js; \
	[ -f "$$WASM_JS" ] || WASM_JS=$$(go env GOROOT)/misc/wasm/wasm_exec.js; \
	cp "$$WASM_JS" web/wasm_exec.js

serve: wasm
	python3 -m http.server 8080 -d web

build-docker: image
	docker compose run --rm dev sh -c "CGO_ENABLED=0 go build -buildvcs=false -o $(BINARY) ./cmd/$(BINARY)"

image:
	docker compose build

test:
	docker compose run --rm -e REQUIRE_DNSDIST=1 dev go test -race ./...

extract:
	go run ./cmd/extract --pdns-dir https://github.com/PowerDNS/pdns.git

clean:
	rm -f $(BINARY)
