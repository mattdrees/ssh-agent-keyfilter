BINARY := ssh-agent-keyfilter
PREFIX ?= /usr/local

.PHONY: build test vet install clean

build:
	go build -o $(BINARY) .

test:
	go test -race ./...

vet:
	go vet ./...

install: build
	install -m 0755 $(BINARY) $(PREFIX)/bin/$(BINARY)

clean:
	rm -f $(BINARY)
