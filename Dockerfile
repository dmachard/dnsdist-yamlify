FROM golang:1.26-bookworm AS go-toolchain

FROM powerdns/dnsdist-21:2.1.0

USER root

RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    ca-certificates \
    gcc \
    libc6-dev \
    && rm -rf /var/lib/apt/lists/*

COPY --from=go-toolchain /usr/local/go /usr/local/go

ENV PATH="/usr/local/go/bin:/go/bin:${PATH}" \
    GOPATH="/go" \
    GOCACHE="/go/cache" \
    LUA_PATH="/etc/dnsdist/?.lua;;"

# Pre-clone reference corpus for reproducible offline tests & benchmarks
RUN git clone --depth 1 https://github.com/dmachard/dnsdist-config-examples.git /examples \
    && mkdir -p /etc/dnsdist \
    && ln -sf /examples/blocklist.txt /etc/dnsdist/blocklist.txt \
    && ln -sf /examples/blocklist.cdb /etc/dnsdist/blocklist.cdb

WORKDIR /workspace

COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -o /usr/local/bin/dnsdist-yamlify ./cmd/dnsdist-yamlify

ENTRYPOINT []
CMD ["/bin/bash"]
