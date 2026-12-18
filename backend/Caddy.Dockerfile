# syntax=docker/dockerfile:1
FROM caddy:2.10.2-alpine@sha256:4c6e91c6ed0e2fa03efd5b44747b625fec79bc9cd06ac5235a779726618e530d

RUN mkdir -p /data /config /tmp \
    && chown -R 10001:10001 /data /config /tmp

USER 10001:10001
