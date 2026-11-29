BIN := zif
PKG := ./cmd/zif

.PHONY: build test vet fmt clean release

build:
	go build -o $(BIN) $(PKG)

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -l -w .

clean:
	rm -rf $(BIN) $(BIN).exe dist

# Cross-compile for Linux, Windows, macOS
release: clean
	mkdir -p dist
	GOOS=linux   GOARCH=amd64 go build -o dist/$(BIN)-linux-amd64 $(PKG)
	GOOS=windows GOARCH=amd64 go build -o dist/$(BIN)-windows-amd64.exe $(PKG)
	GOOS=darwin  GOARCH=arm64 go build -o dist/$(BIN)-darwin-arm64 $(PKG)
