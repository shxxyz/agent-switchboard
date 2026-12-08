.PHONY: all build build-bot test vet run docker clean

BINARY := bin/switchboard

all: test build

build: build-bot
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BINARY) ./cmd/switchboard
	@echo "built $(BINARY)"

build-bot:
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/switchboard-bot ./cmd/switchboard-bot

vet:
	go vet ./...

test: vet
	go test -race -count=1 ./...

run: build
	./$(BINARY) server --public-addr 127.0.0.1:8080 --admin-addr 127.0.0.1:8081 --data-dir ./data

docker:
	docker compose up -d --pull always

clean:
	rm -rf bin
