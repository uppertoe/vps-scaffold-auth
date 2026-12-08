# syntax=docker/dockerfile:1@sha256:4edf897a3ffa55b89f906fc8cc78afdb3f1834cc9c7083565e611a8a7d5fe99e

# --- build stage ---
FROM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src

# Cache modules first.
COPY go.mod go.sum ./
RUN go mod download

COPY . .
# The build: standard, or demo for a demonstration gateway (-tags demo).
# scripts/build-tags.sh refuses any other value, and the runtime stage's
# label names the same build.
ARG GATEWAY_BUILD=standard
# Pure-Go, statically linked, stripped.
RUN tags="$(sh scripts/build-tags.sh "$GATEWAY_BUILD")" && \
    CGO_ENABLED=0 go build -trimpath -tags "$tags" -ldflags="-s -w" -o /out/auth .

# Pre-create the data dir owned by the nonroot uid. When an empty named volume
# is mounted here, Docker copies this ownership onto it, so the service can
# write its SQLite file without running as root. /guard is the same for the
# restore guard's volume (RESTORE_GUARD_DIR), which the backups leave out.
RUN mkdir -p /data /guard && chown 65532:65532 /data /guard

# --- runtime stage ---
# distroless/static: no shell, includes CA certs for SMTP/Resend TLS, runs as
# nonroot. The binary self-probes via `-healthcheck`, so no curl is needed.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/auth /app
COPY --from=build --chown=65532:65532 /data /data
COPY --from=build --chown=65532:65532 /guard /guard
ARG GATEWAY_BUILD=standard
LABEL org.backbar.gateway.build=$GATEWAY_BUILD
USER nonroot:nonroot
# A soft memory ceiling below the compose file's 128 MiB mem_limit, so Go
# collects garbage harder before the container is killed. An operator's own
# GOMEMLIMIT (in .env or the environment) takes precedence over this one.
ENV GOMEMLIMIT=100MiB
EXPOSE 8080
ENTRYPOINT ["/app"]
