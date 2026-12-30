# Contributing to `subknit`

Thank you for contributing to `subknit`!

## Guidelines

1. **Zero external dependencies**: keep `go.mod` strictly Go 1.22+ standard library only.
2. **Test every rule & CLI flag**: run the full verification suite locally before opening a pull request:
   ```bash
   gofmt -l .
   go vet ./...
   go test -count=1 -race -cover ./...
   ./scripts/smoke.sh
   ```
3. **Keep PRs focused**: include regression unit tests alongside rule additions or parser fixes.
