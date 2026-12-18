# Build one service: docker build --build-arg BIN=rl-inspect .
# Kaniko (amd64) does not set BUILDPLATFORM/TARGET*: defaults below, no --platform on FROM.
# Use make images with DEPENDENCY_INPUTS to screen supported dependency metadata.
# Go modules and base image bytes remain unassessed by Community screening.
FROM golang:1.24 AS build
ARG BIN
ARG TARGETOS=linux
ARG TARGETARCH=amd64
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/app ./cmd/$BIN

FROM scratch
ARG BIN
LABEL org.opencontainers.image.source="https://github.com/reversinglabs/rl-openshell" \
      org.opencontainers.image.title="$BIN" \
      org.opencontainers.image.vendor="ReversingLabs"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/app /app
USER 65532:65532
ENTRYPOINT ["/app"]
