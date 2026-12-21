# Portal image. Build context: server/portal.
#
# The unprivileged nginx image runs as uid 101 and listens on 8080 by default;
# nginx.conf is updated to match. No root process is needed in the container.
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.27-alpine
ARG VERSION=0.0.0
ARG REVISION=unknown
LABEL org.opencontainers.image.title="Relando Portal" \
      org.opencontainers.image.description="Relando fleet control Portal" \
      org.opencontainers.image.source="https://github.com/fatterdev/relando" \
      org.opencontainers.image.url="https://relando.fatter.dev" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=3s CMD wget -qO- http://127.0.0.1:8080/ >/dev/null || exit 1
