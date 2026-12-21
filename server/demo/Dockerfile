# Render web service image for the free-tier Relando live demo.
#
# One process tree: MinIO (local artifacts) + Engine + demo service. Postgres is
# Neon (external). The container's filesystem is ephemeral; the service
# re-uploads the pack and artifact on every start and the Neon DB persists.
#
# Build context: repository root.
#   docker build -f server/demo/Dockerfile .

FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY pkg ./pkg
COPY server/engine ./server/engine
COPY server/demo ./server/demo
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/engine ./server/engine/cmd/engine
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/relando-demo-svc ./server/demo/cmd/relando-demo-svc

FROM bitnamilegacy/minio:2025.7.23-debian-12-r5 AS minio

FROM alpine:3.20
RUN apk add --no-cache ca-certificates postgresql-client tzdata \
 && adduser -D -u 10001 relando \
 && mkdir -p /data/minio /migrations \
 && chown -R relando:relando /data
COPY --from=build /out/engine /usr/local/bin/engine
COPY --from=build /out/relando-demo-svc /usr/local/bin/relando-demo-svc
COPY --from=minio /opt/bitnami/minio/bin/minio /usr/local/bin/minio
COPY server/engine/migrations/ /migrations/
COPY server/demo/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

USER relando
ENV ENGINE_ADDR=127.0.0.1:8080 \
    ENGINE_URL=http://127.0.0.1:8080 \
    S3_ENDPOINT=http://127.0.0.1:9000 \
    S3_BUCKET=relando-artifacts \
    ENGINE_SESSION_COOKIE_SECURE=false \
    ENGINE_METRICS_PUBLIC=0

EXPOSE 8090
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
