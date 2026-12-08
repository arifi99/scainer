.PHONY: build test test-race bench vet lint vulncheck fmt run

build:
	go build -o bin/scainer ./cmd/scainer

test:
	go test ./...

test-race:
	go test -race ./...

bench:
	go test -bench=. -benchmem ./internal/engine/... ./internal/gateway/...

vet:
	go vet ./...

lint:
	golangci-lint run

vulncheck:
	govulncheck ./...

fmt:
	gofmt -l -w .

run: build
	./bin/scainer serve -policy policy.example.yaml
