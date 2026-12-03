package sam

import (
	"testing"

	"gosuda.org/ivnp/foundation"
)

func TestSessionPolicyPreservesCryptoOrderAndAuthorizationMode(t *testing.T) {
	var client [32]byte
	for index := range client {
		client[index] = byte(index + 1)
	}
	policy, err := sessionPolicy(map[string]string{
		"I2CP.LEASESETTYPE":     "5",
		"I2CP.LEASESETENCTYPE":  "6,4,7",
		"I2CP.LEASESETAUTHTYPE": "1",
		"I2CP.LEASESETCLIENT.0": string(foundation.EncodeI2PBase64(client[:])),
		"I2CP.LEASESETSECRET":   "not-returned-in-status",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer clearLeaseSetPolicy(&policy)
	if !policy.Encrypted || len(policy.CryptoTypes) != 3 || policy.CryptoTypes[0] != 6 || policy.CryptoTypes[1] != 4 || policy.CryptoTypes[2] != 7 {
		t.Fatalf("crypto policy = %#v", policy.CryptoTypes)
	}
	if len(policy.DHClients) != 1 || policy.DHClients[0] != client || len(policy.PSKClients) != 0 {
		t.Fatal("DH authorization did not map to destination policy")
	}
	if string(policy.Secret) != "not-returned-in-status" {
		t.Fatal("LeaseSet secret was not retained for controller consumption")
	}

	omitted, err := sessionPolicy(map[string]string{})
	if err != nil {
		t.Fatalf("sessionPolicy(empty) = %v", err)
	}
	if omitted.CryptoTypes != nil {
		t.Fatalf("omitted encType = %#v, want nil (inherit router default)", omitted.CryptoTypes)
	}

	for _, tc := range []struct {
		raw  string
		want []uint16
	}{
		{raw: "4,0", want: []uint16{4}},
		{raw: "5,4", want: []uint16{4}},
		{raw: "6,5,7,4", want: []uint16{6, 7, 4}},
		{raw: "4,6,9", want: []uint16{4, 6}},
	} {
		got, err := sessionPolicy(map[string]string{"I2CP.LEASESETENCTYPE": tc.raw})
		if err != nil {
			t.Fatalf("sessionPolicy(%q) = %v", tc.raw, err)
		}
		if len(got.CryptoTypes) != len(tc.want) {
			t.Fatalf("sessionPolicy(%q) = %#v, want %#v", tc.raw, got.CryptoTypes, tc.want)
		}
		for i := range tc.want {
			if got.CryptoTypes[i] != tc.want[i] {
				t.Fatalf("sessionPolicy(%q) = %#v, want %#v", tc.raw, got.CryptoTypes, tc.want)
			}
		}
	}

	for _, invalid := range []string{"0", "5", "9", "0,5", "7,7", "6,,4", " 6,4", "4,6,7,5,0,1,2,3,8"} {
		if _, err = sessionPolicy(map[string]string{"I2CP.LEASESETENCTYPE": invalid}); err == nil {
			t.Fatalf("accepted invalid crypto order %q", invalid)
		}
	}
}
