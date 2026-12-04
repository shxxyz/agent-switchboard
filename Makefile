.PHONY: all build test vet run docker clean

BINARY := bin/switchboard

all: test build

build:
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BINARY) ./cmd/switchboard
	@echo "built $(BINARY)"

vet:
	go vet ./...

test: vet
	go test -race -count=1 ./...

run: build
	./$(BINARY) server --public-addr 127.0.0.1:8080 --admin-addr 127.0.0.1:8081 --data-dir ./data

docker:
	docker compose up -d --build

clean:
	rm -rf bin
