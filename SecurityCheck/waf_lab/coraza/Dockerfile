# Stage 1: Build Caddy with official OWASP Coraza WAF v2 plugin (includes Coraza v3 + CRS v4)
FROM caddy:2-builder-alpine AS builder

RUN xcaddy build \
    --with github.com/corazawaf/coraza-caddy/v2

# Stage 2: Lightweight Alpine runtime
FROM caddy:2-alpine

COPY --from=builder /usr/bin/caddy /usr/bin/caddy
COPY Caddyfile /etc/caddy/Caddyfile

EXPOSE 8080

CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
