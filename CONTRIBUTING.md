# Contributing to scainer

Thank you for your interest in contributing to `scainer`!

## Local Development

Prerequisites: Go (see `go.mod` for the minimum version).

```bash
make build       # build bin/scainer
make test        # run unit tests
make test-race   # run unit tests with race detector
make vet         # run go vet
make lint        # run golangci-lint (if installed)
make fmt         # format Go files with gofmt
```

## Developer Certificate of Origin (DCO)

All commits must include a `Signed-off-by` line certifying that you have the right to submit the code under the [Apache 2.0 License](LICENSE):

```bash
git commit -s -m "feat(detect): add example detector"
```

## Pull Request Checklist

- [ ] Tests added/updated for new behavior (`make test-race` passes)
- [ ] `make vet` and `make fmt` pass cleanly
- [ ] Audit logging never records matched secret values or raw prompt/file contents
- [ ] Documentation updated (`README.md` or `docs/`) if CLI flags, policy schema, or agent behavior changed
- [ ] Commits are signed off (`git commit -s`)
