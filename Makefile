BINARY := heimdall
VERSION ?= dev

.PHONY: build test vet run docker

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o bin/$(BINARY) ./cmd/heimdall

test:
	go test -race ./...

vet:
	go vet ./...

run: build
	./bin/$(BINARY) -config config.example.yaml -dry-run

docker:
	docker build -t $(BINARY):$(VERSION) .
