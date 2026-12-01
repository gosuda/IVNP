# syntax=docker/dockerfile:1

# ------------------------------------------------------------------------------
# Release Packaging Stage (CI SLSA v1.0 L2)
# Usage (from a staging context containing linux/{amd64,arm64}/ivnpd and data/):
#   docker build --target prebuilt -f cmd/ivnpd/Dockerfile <staging-dir>
# ------------------------------------------------------------------------------
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS prebuilt

ARG TARGETOS=linux
ARG TARGETARCH

COPY --chmod=0755 ${TARGETOS}/${TARGETARCH}/ivnpd /ivnpd
COPY --chown=65532:65532 data /data

USER nonroot:nonroot
WORKDIR /data
VOLUME ["/data"]

EXPOSE 443/tcp 443/udp 7070/tcp
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["/ivnpd", "-healthcheck", "http://127.0.0.1:9090/healthz"]

ENTRYPOINT ["/ivnpd"]
CMD ["-config", "/data/ivnp.conf", "-webui=false", "-http-proxy=false", "-socks5=false", "-graceful-shutdown", "10m"]

# ------------------------------------------------------------------------------
# Local Source Build Stage (default target)
# Usage (run from git repository root):
#   docker build -f cmd/ivnpd/Dockerfile -t ivnpd .
# ------------------------------------------------------------------------------
FROM golang:alpine AS builder

WORKDIR /src
RUN apk add --no-cache git ca-certificates

COPY go.mod go.sum* ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w -buildid=" \
    -o /bin/ivnpd \
    ./cmd/ivnpd

RUN mkdir -p /data && chown -R 65532:65532 /data

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS runtime

COPY --from=builder /bin/ivnpd /ivnpd
COPY --from=builder --chown=nonroot:nonroot /data /data

USER nonroot:nonroot
WORKDIR /data
VOLUME ["/data"]

EXPOSE 443/tcp 443/udp 7070/tcp
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["/ivnpd", "-healthcheck", "http://127.0.0.1:9090/healthz"]

ENTRYPOINT ["/ivnpd"]
CMD ["-config", "/data/ivnp.conf", "-webui=false", "-http-proxy=false", "-socks5=false", "-graceful-shutdown", "10m"]
