# Builds proxea-edge from the repo source — context is the repo root.
FROM golang:1.23-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/proxea-edge ./cmd/proxea-edge

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends nftables ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/proxea-edge /usr/local/bin/proxea-edge
# config is bind-mounted from demo/config/edge.yaml
ENTRYPOINT ["/usr/local/bin/proxea-edge", "-config", "/etc/proxea/edge.yaml"]
