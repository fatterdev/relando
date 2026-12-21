# Engine image. Build context: repository root.
#
# The runtime image ships the Engine migrations and the PostgreSQL client so the
# public compose stack can run a one-shot `db-migrate` service from the same
# digest-pinned image. The Engine itself runs as a non-root user.
FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY pkg ./pkg
COPY server/engine ./server/engine
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/engine ./server/engine/cmd/engine

FROM alpine:3.20
ARG VERSION=0.0.0
ARG REVISION=unknown
LABEL org.opencontainers.image.title="Relando Engine" \
      org.opencontainers.image.description="Relando desired-state Engine" \
      org.opencontainers.image.source="https://github.com/fatterdev/relando" \
      org.opencontainers.image.url="https://relando.fatter.dev" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN adduser -D -u 10001 relando \
    && apk add --no-cache ca-certificates postgresql-client

COPY --from=build /out/engine /usr/local/bin/engine
COPY server/engine/migrations /migrations
COPY server/engine/migrate.sh /usr/local/bin/relando-migrate
RUN chmod 0555 /usr/local/bin/relando-migrate

USER relando
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/engine"]
