VERSION   ?= $(patsubst v%,%,$(shell git describe --tags --always --dirty 2>/dev/null || echo dev))
PLATFORMS ?= linux/amd64 linux/arm64 linux/arm darwin/amd64 darwin/arm64 windows/amd64 windows/arm64

GOBUILD = CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)"

.PHONY: build test docs dist clean

# ./isitdns for this machine
build:
	$(GOBUILD) -o isitdns .

# Everything CI checks.
test:
	@test -z "$$(gofmt -l .)" || { gofmt -d .; exit 1; }
	go vet ./...
	go test ./...

# Update docs/ and the examples in README.md after changing what is printed.
docs:
	go test ./tests -run 'Doc|Readme|Demo' -count 1 -update

# What goes into a release.
dist: clean
	@mkdir -p dist
	@set -e; for platform in $(PLATFORMS); do \
		os=$${platform%/*}; arch=$${platform#*/}; \
		file=dist/isitdns-$$os-$$arch; [ $$os != windows ] || file=$$file.exe; \
		echo $$file; \
		GOOS=$$os GOARCH=$$arch GOARM=6 $(GOBUILD) -o $$file .; \
	done
	@cd dist && if command -v sha256sum >/dev/null; then sha256sum isitdns-*; else shasum -a 256 isitdns-*; fi > checksums.txt

clean:
	rm -f isitdns dist/isitdns-* dist/checksums.txt
