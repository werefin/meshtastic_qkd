# Multi-stage build: compile on any host, run a minimal static image on the Pi.
FROM golang:1.22-bookworm AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
# CGO disabled -> fully static binary, no libc dependency in the final image.
RUN CGO_ENABLED=0 go build -o /kms ./cmd/kms

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /kms /app/kms
# config.json, certs/, keys/, logs/ are expected to be bind-mounted at runtime
# (see docker-compose.yml) so certs and state survive container rebuilds.
EXPOSE 8080
ENTRYPOINT ["/app/kms", "-config", "/app/config.json"]
