IMG ?= ghcr.io/scclabs/resview-nri:latest
GOARCH ?= amd64
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: test vet build docker-build docker-push helm-lint

test:
	go test -race ./...

vet:
	go vet ./...
	GOOS=linux GOARCH=$(GOARCH) go vet ./...

build:
	CGO_ENABLED=0 GOOS=linux GOARCH=$(GOARCH) \
		go build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o bin/resview-nri ./cmd/resview-nri

docker-build:
	docker build --platform linux/$(GOARCH) --build-arg TARGETARCH=$(GOARCH) --build-arg VERSION=$(VERSION) -t $(IMG) .

docker-push:
	docker push $(IMG)

helm-lint:
	helm lint charts/resview-nri
	helm template resview-nri charts/resview-nri >/dev/null
	helm template resview-nri charts/resview-nri --set admissionPolicy.enabled=true --set metrics.addr=":9402" --set metrics.serviceMonitor.enabled=true >/dev/null
