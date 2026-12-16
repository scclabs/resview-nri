IMG ?= ghcr.io/scclabs/resview-nri:latest
GOARCH ?= amd64
DOCKER_ARCH ?= $(shell docker info --format '{{.Architecture}}' 2>/dev/null | sed -e 's/aarch64/arm64/' -e 's/x86_64/amd64/')
E2E_LINUX_ARCH ?= $(if $(DOCKER_ARCH),$(DOCKER_ARCH),$(GOARCH))
E2E_LINUX_FLAGS ?=
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: test test-e2e test-e2e-linux test-e2e-docker test-e2e-k8s vet build docker-build docker-push helm-lint

test:
	go test -race ./...

test-e2e:
	go test -v -race -count=1 ./test/e2e/...

test-e2e-linux:
	CGO_ENABLED=0 go test -v -tags=e2e_linux -count=1 $(E2E_LINUX_FLAGS) ./test/e2e/...

test-e2e-docker:
	@tmp=$$(mktemp -d); \
	trap 'rm -rf "$$tmp"' EXIT; \
	CGO_ENABLED=0 GOOS=linux GOARCH=$(E2E_LINUX_ARCH) go build -trimpath -ldflags="-s -w -X main.version=e2e-v1.0.0" -o "$$tmp/resview-nri" ./cmd/resview-nri && \
	CGO_ENABLED=0 GOOS=linux GOARCH=$(E2E_LINUX_ARCH) go test -tags=e2e_linux -c -o "$$tmp/e2e.test" ./test/e2e && \
	docker run --rm --privileged --cgroupns=private \
		-v "$(CURDIR):/repo:ro" \
		-v "$$tmp:/bin-e2e:ro" \
		-w /repo/test/e2e \
		-e RESVIEW_E2E_BIN=/bin-e2e/resview-nri \
		alpine:3.21 \
		/bin-e2e/e2e.test -test.v -test.timeout=180s $(E2E_LINUX_FLAGS)

test-e2e-k8s:
	go test -v -tags=e2e_k8s -count=1 -run '^TestE2EK8s' -timeout=300s ./test/e2e/...

vet:
	go vet ./...
	GOOS=linux GOARCH=$(GOARCH) go vet ./...
	GOOS=linux GOARCH=$(GOARCH) go vet -tags=e2e_linux ./test/e2e/...
	go vet -tags=e2e_k8s ./test/e2e/...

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
