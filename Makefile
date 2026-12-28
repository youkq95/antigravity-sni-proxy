VERSION ?= dev
BINARY  := build/antigravity-sni-relay

.PHONY: build test check clean

build:
	@mkdir -p build
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o $(BINARY) ./cmd/antigravity-sni-relay

test:
	go vet ./...
	go test -v -race ./...
	python3 -m unittest discover -s scripts -p 'test_*.py' -v
	bash -n scripts/antigravity-sni-proxy.sh

check: build
	./$(BINARY) -proxy "$${PROXY:-http://127.0.0.1:7890}" -check "$${TARGETS:-www.googleapis.com,oauth2.googleapis.com,slides.googleapis.com,docs.googleapis.com}"

clean:
	rm -rf build dist
