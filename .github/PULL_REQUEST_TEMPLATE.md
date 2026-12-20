## Summary

- State what changed and why.

## Sibling Paths Audited

- For security, concurrency, boundary, state-transition, or error-handling changes, list the symmetric counterpart paths checked (for example: `Encrypt`/`Decrypt`, `*AndPublish`/`ReleaseSensitive`, `VQUIC`/`SSU2`, `Describe`/`SOAP`, `reseed`/`ivnp-reseed`) and confirm matching regression coverage. Write `N/A` if not applicable.

## Verification

- `go run gosuda.org/ivnp/tools/importformatter -write`
- `go test -race -count=1 ./...`
- `go vet -vettool="$(go env GOPATH)/bin/checklocks" -inferred=false ./...`
- `gojgp lint ./...`

## Documentation Sync

- Note updated documentation files (`README.md`, `docs/*.md`, `cmd/ivnp-reseed/README.md`) or `N/A`.
