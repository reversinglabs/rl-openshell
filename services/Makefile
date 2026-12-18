MOD=github.com/reversinglabs/rl-openshell
VERSION?=0.1.0
REGISTRY?=registry.reversinglabs.com/openshell
BINS=rl-inspect rl-interceptor rl-enrich
DEPENDENCY_INPUTS?=
ADMISSION_DIR:=$(abspath ../admission)

.PHONY: all build test proto images push screen-dependencies
all: build
screen-dependencies:
	@echo 'Operator-supplied inputs may be incomplete. Unassessed: Go modules, C libraries, OCI images, and arbitrary archive bytes.' >&2
	@set -e; set -- $(DEPENDENCY_INPUTS); \
	if [ "$$#" -eq 0 ]; then echo 'DEPENDENCY_INPUTS must contain at least one supported dependency input.' >&2; exit 1; fi; \
	for input do \
		case "$$input" in pkg:*|/*) ;; *) input="$$PWD/$$input" ;; esac; \
		uv run --directory "$(ADMISSION_DIR)" --with requests python -m rl_admission scan-dependencies "$$input"; \
	done
build: screen-dependencies
	@set -e; for b in $(BINS); do CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/$$b ./cmd/$$b; done
test:
	go vet ./cmd/... ./internal/... && go test ./...
proto:
	./scripts/gen-proto.sh
images: screen-dependencies
	@set -e; for b in $(BINS); do docker build -f build/Dockerfile --build-arg BIN=$$b -t $(REGISTRY)/$$b:$(VERSION) .; done
push: screen-dependencies
	@set -e; for b in $(BINS); do docker push $(REGISTRY)/$$b:$(VERSION); done
