FROM golang:1.26-bookworm AS go-toolchain

FROM powerdns/dnsdist-21:2.1.0

USER root

RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    ca-certificates \
    gcc \
    libc6-dev \
    openssl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=go-toolchain /usr/local/go /usr/local/go

ENV PATH="/usr/local/go/bin:/go/bin:${PATH}" \
    GOPATH="/go" \
    GOCACHE="/go/cache" \
    LUA_PATH="/etc/dnsdist/?.lua;;"

# Pre-clone reference corpus for reproducible offline tests & benchmarks
RUN git clone --depth 1 https://github.com/dmachard/dnsdist-config-examples.git /examples \
    && mkdir -p /etc/dnsdist /var/lib/dnsdist \
    && ln -sf /examples/blocklist.txt /etc/dnsdist/blocklist.txt \
    && ln -sf /examples/blocklist.cdb /etc/dnsdist/blocklist.cdb \
    && openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=localhost" \
       -keyout /etc/dnsdist/key.pem -out /etc/dnsdist/cert.pem \
    && printf 'generateDNSCryptProviderKeys("/var/lib/dnsdist/providerPublic.key", "/var/lib/dnsdist/providerPrivate.key")\ngenerateDNSCryptCertificate("/var/lib/dnsdist/providerPrivate.key", "/var/lib/dnsdist/resolver.cert", "/var/lib/dnsdist/resolver.key", 1, os.time(), os.time() + 31536000)\n' > /tmp/gen-dnscrypt.lua \
    && dnsdist --check-config -C /tmp/gen-dnscrypt.lua \
    && rm -f /tmp/gen-dnscrypt.lua

WORKDIR /workspace

COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -o /usr/local/bin/dnsdist-yamlify ./cmd/dnsdist-yamlify

ENTRYPOINT []
CMD ["/bin/bash"]
