# Production image for proxea-edge — multi-arch (amd64/arm64).
# Built and published to ghcr.io by .github/workflows/docker-publish.yml.
#
# The edge needs NET_ADMIN for the layer-4 nftables bans:
#   docker run --cap-add NET_ADMIN ...
# Without it everything works except ban installation (fails open in logs,
# closed at HTTP layer — see docs/03-threat-model.md).
#
# Config is expected at /etc/proxea/edge.yaml (bind-mount yours):
#   -v /srv/proxea/edge.yaml:/etc/proxea/edge.yaml:ro
FROM golang:1.26-bookworm AS build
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
ENTRYPOINT ["/usr/local/bin/proxea-edge", "-config", "/etc/proxea/edge.yaml"]
