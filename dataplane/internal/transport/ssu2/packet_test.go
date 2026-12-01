package ssu2

import (
	"bytes"
	"errors"
	"sync"
	"testing"

	"golang.org/x/crypto/chacha20"
	"gosuda.org/ivnp/cryptography"
)

func TestHeaderRoundTrips(t *testing.T) {
	long := LongHeader{DestinationID: 1, PacketNumber: 2, Type: SessionRequest, Version: Version, NetworkID: NetworkID, SourceID: 3, Token: 4}
	var longWire [LongHeaderLen]byte
	if err := long.MarshalTo(longWire[:]); err != nil {
		t.Fatal(err)
	}
	parsedLong, err := ParseLongHeader(longWire[:], NetworkID)
	if err != nil || parsedLong != long {
		t.Fatalf("long header = %#v, %v", parsedLong, err)
	}
	short := ShortHeader{DestinationID: 1, Type: SessionConfirmed, Fragment: 1}
	var shortWire [ShortHeaderLen]byte
	if err := short.MarshalTo(shortWire[:]); err != nil {
		t.Fatal(err)
	}
	parsedShort, err := ParseShortHeader(shortWire[:])
	if err != nil || parsedShort != short {
		t.Fatalf("short header = %#v, %v", parsedShort, err)
	}
}

func TestHeaderProtectionIsReversible(t *testing.T) {
	packet := make([]byte, MinPacketLen)
	for i := range packet {
		packet[i] = byte(i)
	}
	original := append([]byte(nil), packet...)
	key1, key2 := make([]byte, 32), make([]byte, 32)
	for i := range key1 {
		key1[i], key2[i] = byte(i), byte(i+32)
	}
	if err := ProtectHeader(packet, key1, key2, 0); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(packet, original) {
		t.Fatal("header protection did not change packet")
	}
	if err := ProtectHeader(packet, key1, key2, 0); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(packet, original) {
		t.Fatal("header protection did not reverse")
	}
}

func TestDataCipherRoundTrip(t *testing.T) {
	dataKey, headerKey1, headerKey2 := make([]byte, 32), make([]byte, 32), make([]byte, 32)
	for i := range dataKey {
		dataKey[i], headerKey1[i], headerKey2[i] = byte(i), byte(i+32), byte(i+64)
	}
	cipher, err := NewDataCipher(dataKey, headerKey1, headerKey2)
	if err != nil {
		t.Fatal(err)
	}
	header := ShortHeader{DestinationID: 42, PacketNumber: 7, Type: Data}
	plaintext := []byte{0, 0, 4, 0, 0, 0, 1, 254}
	packet := make([]byte, ShortHeaderLen+len(plaintext)+PacketTagLen)
	sealed, err := cipher.SealDataTo(packet, header, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(plaintext))
	parsed, opened, err := cipher.OpenDataTo(out, sealed)
	if err != nil || parsed != header || !bytes.Equal(opened, plaintext) {
		t.Fatalf("OpenDataTo() = %#v, %x, %v", parsed, opened, err)
	}
}

func TestDataCipherConcurrentPacketNumbers(t *testing.T) {
	cipher, err := NewDataCipher(make([]byte, 32), make([]byte, 32), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte{0, 0, 4, 0, 0, 0, 1, 254}
	var workers sync.WaitGroup
	for packetNumber := uint32(1); packetNumber <= 64; packetNumber++ {
		workers.Add(1)
		go func(packetNumber uint32) {
			defer workers.Done()
			header := ShortHeader{DestinationID: 42, PacketNumber: packetNumber, Type: Data}
			packet := make([]byte, ShortHeaderLen+len(plaintext)+PacketTagLen)
			sealed, err := cipher.SealDataTo(packet, header, plaintext)
			if err != nil {
				t.Error(err)
				return
			}
			openedHeader, opened, err := cipher.OpenDataTo(make([]byte, len(plaintext)), sealed)
			if err != nil || openedHeader != header || !bytes.Equal(opened, plaintext) {
				t.Errorf("packet %d = %#v, %x, %v", packetNumber, openedHeader, opened, err)
			}
		}(packetNumber)
	}
	workers.Wait()
}

func TestDataCipherRejectsPacketBounds(t *testing.T) {
	cipher, err := NewDataCipher(make([]byte, 32), make([]byte, 32), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cipher.SealDataTo(make([]byte, 40), ShortHeader{Type: Data}, make([]byte, 7)); !errors.Is(err, ErrPacketLength) {
		t.Fatalf("short plaintext = %v", err)
	}
	if _, _, err := cipher.OpenDataTo(nil, make([]byte, MinPacketLen-1)); !errors.Is(err, ErrPacketLength) {
		t.Fatalf("short packet = %v", err)
	}
}

// +checklocksignore
func TestDataCipherReleaseZeroizesAndRejectsUse(t *testing.T) {
	cipher, err := NewDataCipher(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	aead := cipher.aead
	cipher.ReleaseSensitive()
	cipher.ReleaseSensitive()
	if cipher.headerKey1 != [32]byte{} || cipher.headerKey2 != [32]byte{} || cipher.nonce != [12]byte{} || cipher.aad != [ShortHeaderLen]byte{} || !cipher.released {
		t.Fatal("released data cipher retained key state")
	}
	if aead == nil {
		t.Fatal("released data cipher lost its child reference")
	}
	if _, err := aead.SealTo(make([]byte, cryptography.ChaChaTagSize), make([]byte, cryptography.ChaChaNonceSize), nil, nil); !errors.Is(err, cryptography.ErrSensitiveReleased) {
		t.Fatalf("released data cipher AEAD remained usable: %v", err)
	}
	if _, err := cipher.SealDataTo(make([]byte, MinPacketLen), ShortHeader{Type: Data}, make([]byte, 8)); !errors.Is(err, cryptography.ErrSensitiveReleased) {
		t.Fatalf("SealDataTo after release = %v", err)
	}
}

func BenchmarkSealDataTo(b *testing.B) {
	cipher, err := NewDataCipher(make([]byte, 32), make([]byte, 32), make([]byte, 32))
	if err != nil {
		b.Fatal(err)
	}
	plaintext := make([]byte, 1024)
	packet := make([]byte, ShortHeaderLen+len(plaintext)+PacketTagLen)
	header := ShortHeader{DestinationID: 1, Type: Data}
	b.ReportAllocs()
	for b.Loop() {
		header.PacketNumber++
		if _, err := cipher.SealDataTo(packet, header, plaintext); err != nil {
			b.Fatal(err)
		}
	}
}

func TestXORHeaderBlockMatchesStdlibChaCha20(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i*7 + 3)
	}
	for seed := range byte(5) {
		var iv [12]byte
		for i := range iv {
			iv[i] = byte(i*13 + int(seed)*17)
		}
		for _, length := range []int{1, 8, 16, 32, 64} {
			got := make([]byte, length)
			want := make([]byte, length)
			for i := range got {
				got[i] = byte(i*5 + int(seed) + 1)
				want[i] = got[i]
			}
			xorHeaderBlock(got, key[:], iv[:])
			stream, err := chacha20.NewUnauthenticatedCipher(key[:], iv[:])
			if err != nil {
				t.Fatal(err)
			}
			stream.SetCounter(1)
			stream.XORKeyStream(want, want)
			if !bytes.Equal(got, want) {
				t.Fatalf("seed=%d len=%d mismatch:\ngot:  %x\nwant: %x", seed, length, got, want)
			}
		}
	}
}

func TestProtectHeaderBoundsAndOpenDataToTypeEnforcement(t *testing.T) {
	key1 := bytes.Repeat([]byte{0x11}, 32)
	key2 := bytes.Repeat([]byte{0x22}, 32)

	// Overlapping extra region and 24-byte nonce tail must be rejected.
	if err := ProtectHeader(make([]byte, ShortHeaderLen+16+23), key1, key2, 16); !errors.Is(err, ErrHeaderProtection) {
		t.Fatalf("ProtectHeader(extra=16, len=55) = %v, want ErrHeaderProtection", err)
	}
	if err := ProtectHeader(make([]byte, ShortHeaderLen+48+23), key1, key2, 48); !errors.Is(err, ErrHeaderProtection) {
		t.Fatalf("ProtectHeader(extra=48, len=87) = %v, want ErrHeaderProtection", err)
	}

	// Exact boundary (len == ShortHeaderLen+48+24 == 88) must succeed and be strictly reversible.
	pkt88 := make([]byte, ShortHeaderLen+48+24)
	for i := range pkt88 {
		pkt88[i] = byte(i)
	}
	orig88 := bytes.Clone(pkt88)
	if err := ProtectHeader(pkt88, key1, key2, 48); err != nil {
		t.Fatalf("ProtectHeader(extra=48, len=88) = %v", err)
	}
	if err := ProtectHeader(pkt88, key1, key2, 48); err != nil {
		t.Fatalf("ProtectHeader reverse(extra=48, len=88) = %v", err)
	}
	if !bytes.Equal(pkt88, orig88) {
		t.Fatal("ProtectHeader(extra=48, len=88) was not reversible")
	}

	// OpenDataTo must reject a valid AEAD packet carrying a SessionConfirmed short header.
	dataKey := bytes.Repeat([]byte{0x33}, 32)
	dc, err := NewDataCipher(dataKey, key1, key2)
	if err != nil {
		t.Fatal(err)
	}
	defer dc.ReleaseSensitive()

	forged := make([]byte, ShortHeaderLen+8+PacketTagLen)
	scHdr := ShortHeader{DestinationID: 99, PacketNumber: 0, Type: SessionConfirmed, Fragment: 1, Flags: 0}
	if err := scHdr.MarshalTo(forged[:ShortHeaderLen]); err != nil {
		t.Fatal(err)
	}
	var nonce [cryptography.ChaChaNonceSize]byte
	if _, err := cryptography.SealChaCha20Poly1305To(forged[ShortHeaderLen:], dataKey, nonce[:], make([]byte, 8), forged[:ShortHeaderLen]); err != nil {
		t.Fatal(err)
	}
	if err := ProtectHeader(forged, key1, key2, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := dc.OpenDataTo(make([]byte, 8), forged); !errors.Is(err, ErrPacketType) {
		t.Fatalf("OpenDataTo(SessionConfirmed) = %v, want ErrPacketType", err)
	}
}

func TestDataCipherUnlockedAndWithDestinationDoesNotMutatePacket(t *testing.T) {
	dataKey := bytes.Repeat([]byte{0x41}, 32)
	key1 := bytes.Repeat([]byte{0x42}, 32)
	key2 := bytes.Repeat([]byte{0x43}, 32)
	dc, err := NewDataCipher(dataKey, key1, key2)
	if err != nil {
		t.Fatal(err)
	}
	defer dc.ReleaseSensitive()

	header := ShortHeader{DestinationID: 0x0102030405060708, PacketNumber: 99, Type: Data, Fragment: 1}
	plaintext := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	buf := make([]byte, ShortHeaderLen+len(plaintext)+PacketTagLen)
	sealed, err := dc.SealDataToUnlocked(buf, header, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	orig := bytes.Clone(sealed)

	out := make([]byte, len(plaintext))
	gotHdr, gotPlain, err := dc.OpenDataToWithDestinationUnlocked(out, sealed, header.DestinationID)
	if err != nil || gotHdr != header || !bytes.Equal(gotPlain, plaintext) {
		t.Fatalf("OpenDataToWithDestinationUnlocked() = (%#v, %x, %v)", gotHdr, gotPlain, err)
	}
	if !bytes.Equal(sealed, orig) {
		t.Fatal("OpenDataToWithDestinationUnlocked mutated packet bytes")
	}

	gotHdr, gotPlain, err = dc.OpenDataToUnlocked(out, sealed)
	if err != nil || gotHdr != header || !bytes.Equal(gotPlain, plaintext) {
		t.Fatalf("OpenDataToUnlocked() = (%#v, %x, %v)", gotHdr, gotPlain, err)
	}
	if !bytes.Equal(sealed, orig) {
		t.Fatal("OpenDataToUnlocked mutated packet bytes")
	}

	// Wrong destination ID must fail auth without mutating packet bytes.
	if _, _, err := dc.OpenDataToWithDestinationUnlocked(out, sealed, header.DestinationID^1); err == nil {
		t.Fatal("OpenDataToWithDestinationUnlocked accepted mismatched destination ID")
	}
	if !bytes.Equal(sealed, orig) {
		t.Fatal("failed OpenDataToWithDestinationUnlocked mutated packet bytes")
	}
}

func BenchmarkOpenDataToWithDestinationUnlocked(b *testing.B) {
	cipher, err := NewDataCipher(make([]byte, 32), make([]byte, 32), make([]byte, 32))
	if err != nil {
		b.Fatal(err)
	}
	plaintext := make([]byte, 1024)
	packet := make([]byte, ShortHeaderLen+len(plaintext)+PacketTagLen)
	header := ShortHeader{DestinationID: 42, PacketNumber: 1, Type: Data}
	sealed, err := cipher.SealDataToUnlocked(packet, header, plaintext)
	if err != nil {
		b.Fatal(err)
	}
	out := make([]byte, len(plaintext))
	b.ReportAllocs()
	for b.Loop() {
		if _, _, err := cipher.OpenDataToWithDestinationUnlocked(out, sealed, 42); err != nil {
			b.Fatal(err)
		}
	}
}
