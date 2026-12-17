# Engine image. Build context: repository root.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY pkg ./pkg
COPY server/engine ./server/engine
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/engine ./server/engine/cmd/engine

FROM alpine:3.20
RUN adduser -D -u 10001 relando && apk add --no-cache ca-certificates
USER relando
COPY --from=build /out/engine /usr/local/bin/engine
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/engine"]