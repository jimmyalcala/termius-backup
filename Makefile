PREFIX ?= /usr/local/bin
VERSION := 1.1.0

.PHONY: build build-all test install uninstall clean

test:
	go test -v ./...

build:
	go build -ldflags="-s -w" -o tb .

build-all:
	GOOS=darwin  GOARCH=amd64 go build -ldflags="-s -w" -o dist/tb-darwin-amd64 .
	GOOS=darwin  GOARCH=arm64 go build -ldflags="-s -w" -o dist/tb-darwin-arm64 .
	GOOS=linux   GOARCH=amd64 go build -ldflags="-s -w" -o dist/tb-linux-amd64 .
	GOOS=linux   GOARCH=arm64 go build -ldflags="-s -w" -o dist/tb-linux-arm64 .
	GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o dist/tb-windows-amd64.exe .

install: build
	install -m 755 tb $(PREFIX)/tb

uninstall:
	rm -f $(PREFIX)/tb

clean:
	rm -f tb tb.exe
	rm -rf dist/
