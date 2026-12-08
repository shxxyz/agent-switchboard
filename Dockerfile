# syntax=docker/dockerfile:1

FROM golang:1.27-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/switchboard ./cmd/switchboard

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata \
 && addgroup -S switchboard \
 && adduser -S -G switchboard -H -s /sbin/nologin switchboard \
 && mkdir -p /data \
 && chown -R switchboard:switchboard /data

COPY --from=builder /out/switchboard /usr/local/bin/switchboard

USER switchboard
WORKDIR /data

ENV SWITCHBOARD_PUBLIC_ADDR=":8080" \
    SWITCHBOARD_ADMIN_ADDR=":8081" \
    SWITCHBOARD_DATA_DIR="/data"

# 8080 = Public MCP / Agent API / WSS (point Cloudflare Tunnel ONLY to this port)
# 8081 = Private WebUI / Admin API (bind ONLY to 127.0.0.1, never expose publicly)
EXPOSE 8080 8081

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/switchboard", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/switchboard"]
CMD ["server"]
