package ivnp

import (
	"context"
	"errors"
	"testing"
)

var errStubAddrNotFound = errors.New("not found")

type stubAddrResolver struct {
	hash Hash
}

func (s stubAddrResolver) LookupDestination(_ context.Context, name string) (Hash, error) {
	if name == "bank.i2p" {
		return s.hash, nil
	}
	return Hash{}, errStubAddrNotFound
}

func TestResolveAddrRejectsUnicodeFolding(t *testing.T) {
	t.Parallel()

	resolver := stubAddrResolver{hash: Hash{1, 2, 3}}
	got, err := resolveAddr(t.Context(), resolver, "BANK.I2P:80")
	if err != nil || got.Hash != resolver.hash || got.Port != 80 {
		t.Fatalf("resolveAddr(BANK.I2P:80) = (%+v, %v), want valid hash on port 80", got, err)
	}
	for _, bad := range []string{
		"ban\u212a.i2p:80",
		"te\u017ft.i2p:80",
		"\u00a0bank.i2p:80",
	} {
		if _, err := resolveAddr(t.Context(), resolver, bad); !errors.Is(err, ErrAddressInvalid) {
			t.Fatalf("resolveAddr(%q) err = %v, want ErrAddressInvalid", bad, err)
		}
	}
}
