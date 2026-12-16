APP := hy2shim
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null | sed 's/^v//' || echo "0.1.0")
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "dev")
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)

.PHONY: tidy build package clean

tidy:
	go mod tidy

build:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o dist/$(APP)-amd64 .
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o dist/$(APP)-arm64 .

package: build
	chmod +x deploy/scripts/*.sh
	cp dist/$(APP)-amd64 dist/$(APP)
	VERSION=$(VERSION) ARCH=amd64 nfpm pkg --config deploy/nfpm.yaml --packager deb --target dist/
	VERSION=$(VERSION) ARCH=amd64 nfpm pkg --config deploy/nfpm.yaml --packager rpm --target dist/
	cp dist/$(APP)-arm64 dist/$(APP)
	VERSION=$(VERSION) ARCH=arm64 nfpm pkg --config deploy/nfpm.yaml --packager deb --target dist/
	VERSION=$(VERSION) ARCH=arm64 nfpm pkg --config deploy/nfpm.yaml --packager rpm --target dist/
	rm -f dist/$(APP)
	(cd dist && sha256sum *.deb *.rpm $(APP)-amd64 $(APP)-arm64 > SHA256SUMS)

clean:
	rm -rf dist