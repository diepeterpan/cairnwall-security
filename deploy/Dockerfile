# Stage 1: Build React SPA
FROM node:22-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json* ./
RUN npm ci
COPY web/ ./
RUN npm run build

# Stage 2: Build Go server, ctl, and multi-arch host agent binaries
FROM golang:alpine AS go-builder
WORKDIR /src
ARG VERSION=""
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web-builder /src/web/dist ./web/dist
RUN VER="${VERSION:-$(tr -d '[:space:]' < VERSION)}" && \
    CGO_ENABLED=0 go build -ldflags="-s -w -X github.com/diepeterpan/cairnwall/internal/version.Version=${VER}" -o /out/cairnwall-server ./cmd/server && \
    CGO_ENABLED=0 go build -ldflags="-s -w -X github.com/diepeterpan/cairnwall/internal/version.Version=${VER}" -o /out/cairnwall-ctl ./cmd/cairnwall-ctl && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w -X github.com/diepeterpan/cairnwall/internal/version.Version=${VER}" -o /out/agents/cairnwall-agent-linux-amd64 ./cmd/agent && \
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w -X github.com/diepeterpan/cairnwall/internal/version.Version=${VER}" -o /out/agents/cairnwall-agent-linux-arm64 ./cmd/agent && \
    (cd /out/agents && sha256sum cairnwall-agent-linux-* > SHA256SUMS)

# Stage 3: Minimal unprivileged runtime
FROM alpine:3.21
RUN apk upgrade --no-cache && \
    apk add --no-cache ca-certificates && \
    addgroup -g 1990 cairnwall && \
    adduser -D -u 1990 -G cairnwall cairnwall && \
    mkdir -p /data /run/cairnwall /opt/cairnwall/agents && \
    chown -R cairnwall:cairnwall /data /run/cairnwall

COPY --from=go-builder /out/cairnwall-server /usr/local/bin/cairnwall-server
COPY --from=go-builder /out/cairnwall-ctl /usr/local/bin/cairnwall-ctl
COPY --from=go-builder /out/agents/ /opt/cairnwall/agents/

USER cairnwall
WORKDIR /data
EXPOSE 8443

ENV CAIRNWALL_DATA_DIR=/data \
    CAIRNWALL_AGENT_SOCK=/run/cairnwall/agent.sock \
    CAIRNWALL_AGENTS_DIR=/opt/cairnwall/agents \
    CAIRNWALL_LISTEN=:8443

ENTRYPOINT ["/usr/local/bin/cairnwall-server"]
