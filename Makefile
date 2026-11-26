.PHONY: build test vet fmt run

build:
	go build -o bin/scainer ./cmd/scainer

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -l -w .

run: build
	./bin/scainer serve -policy policy.example.yaml
