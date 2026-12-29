FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS TARGETARCH VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o /smtp-router ./cmd/smtp-router
RUN mkdir -p /out/config /out/data

FROM scratch
# Needed to verify HTTPS and SMTP upstreams and the identity provider.
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /smtp-router /smtp-router
COPY --from=builder --chown=10001:10001 /out/ /
USER 10001:10001
EXPOSE 8080 2525
ENTRYPOINT ["/smtp-router"]
CMD ["serve", "-config", "/config/config.json", "-addr", ":8080", "-smtp-addr", ":2525", "-db", "/data/smtp-router.db"]
