# Build static resview-nri binary (serves daemon, --serve-fuse, --oci-hook, and --health-check modes)
ARG BASE_IMAGE=golang:1.26
FROM --platform=$BUILDPLATFORM ${BASE_IMAGE} AS builder
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev

WORKDIR /workspace
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
	go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o resview-nri ./cmd/resview-nri

FROM gcr.io/distroless/static:nonroot
USER 0:0
COPY --from=builder /workspace/resview-nri /resview-nri
ENTRYPOINT ["/resview-nri"]
