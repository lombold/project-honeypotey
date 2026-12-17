# syntax=docker/dockerfile:1

# ---- build ----
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
RUN apk add --no-cache ca-certificates
WORKDIR /src
# cache modules (none today, but keeps future builds fast)
COPY go.mod ./
RUN go mod download
COPY . .
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /honeypotey ./cmd/honeypotey

# ---- run ----
FROM scratch
# CA certificates are needed for HTTPS alert webhooks.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /honeypotey /honeypotey

# Unprivileged, no writable layer needed at runtime.
USER 65532:65532
EXPOSE 8080 8443 9090

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/honeypotey", "healthcheck"]

ENTRYPOINT ["/honeypotey"]
