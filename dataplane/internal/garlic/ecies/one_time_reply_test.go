package garlicecies

import (
	"encoding/binary"
	"errors"
	"testing"

	"gosuda.org/ivnp/cryptography"
	"gosuda.org/ivnp/foundation"
)

func TestOneTimeReplyExistingSessionRoundTripAndPadding(t *testing.T) {
	key, tag := testShortBuildReplyKey(), testShortBuildReplyTag()
	reply := testShortBuildReply()
	padding := []byte{1, 2, 3, 4}
	sealed := make([]byte, 8+13+len(reply.Payload)+len(padding)+3+cryptography.ChaChaTagSize)
	sealed, err := SealOneTimeReplyExistingSession(sealed, key, tag, reply, padding)
	if err != nil {
		t.Fatal(err)
	}
	if string(sealed[:8]) != string(tag[:]) {
		t.Fatal("clear existing-session tag was not preserved")
	}
	plaintext := make([]byte, len(sealed)-8-cryptography.ChaChaTagSize)
	opened, err := OpenOneTimeReplyExistingSession(plaintext, key, tag, sealed)
	if err != nil {
		t.Fatal(err)
	}
	expiration, ok := foundation.I2NPEncodeTransportExpiration(reply.Header.Expiration)
	if !ok {
		t.Fatal("test expiration is not encodable")
	}
	wantHeader := reply.Header
	wantHeader.Expiration = foundation.I2NPDecodeTransportExpiration(expiration)
	if opened.Header != wantHeader || string(opened.Payload) != string(reply.Payload) {
		t.Fatalf("opened reply = %#v, want header %#v payload %x", opened, wantHeader, reply.Payload)
	}
	if len(opened.Payload) != 0 && &opened.Payload[0] != &plaintext[13] {
		t.Fatal("opened payload does not alias caller storage")
	}
}

func TestOneTimeReplyExistingSessionRejectsTamperingAndOversizedPadding(t *testing.T) {
	key, tag := testShortBuildReplyKey(), testShortBuildReplyTag()
	reply := testShortBuildReply()
	sealed := make([]byte, 8+13+len(reply.Payload)+cryptography.ChaChaTagSize)
	sealed, err := SealOneTimeReplyExistingSession(sealed, key, tag, reply, nil)
	if err != nil {
		t.Fatal(err)
	}
	sealed[len(sealed)-1] ^= 1
	if _, err = OpenOneTimeReplyExistingSession(make([]byte, len(sealed)-8-cryptography.ChaChaTagSize), key, tag, sealed); !errors.Is(err, ErrOneTimeReplyExistingSession) {
		t.Fatalf("tampered reply error = %v", err)
	}
	tooLargePadding := make([]byte, uint16Max+1)
	if _, err = SealOneTimeReplyExistingSession(make([]byte, maxOneTimeReplyPlaintext+8+cryptography.ChaChaTagSize), key, tag, reply, tooLargePadding); !errors.Is(err, ErrOneTimeReplyExistingSession) {
		t.Fatalf("oversized padding error = %v", err)
	}
}

func testShortBuildReply() foundation.I2NPMessage {
	return foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPOutboundTunnelBuildReply, ID: 9, Expiration: 10_000},
		Payload: append([]byte{1}, make([]byte, foundation.I2NPShortBuildRecordLen)...),
	}
}

func testShortBuildReplyKey() (key [cryptography.ChaChaKeySize]byte) {
	for index := range key {
		key[index] = byte(index + 1)
	}
	return key
}

func testShortBuildReplyTag() (tag [oneTimeReplyTagLen]byte) {
	for index := range tag {
		tag[index] = byte(index + 10)
	}
	return tag
}

func TestParseOneTimeReplyExistingSessionSpec144TLVStream(t *testing.T) {
	reply := testShortBuildReply()
	expSec, ok := foundation.I2NPEncodeTransportExpiration(reply.Header.Expiration)
	if !ok {
		t.Fatal("expiration not encodable")
	}
	buildCloveBlock := func() []byte {
		cloveLen := oneTimeReplyCloveHeader + len(reply.Payload)
		b := make([]byte, oneTimeReplyBlockHeader+cloveLen)
		b[0] = oneTimeReplyCloveBlock
		binary.BigEndian.PutUint16(b[1:3], uint16(cloveLen))
		b[3] = 0 // LOCAL
		b[4] = byte(reply.Header.Type)
		binary.BigEndian.PutUint32(b[5:9], reply.Header.ID)
		binary.BigEndian.PutUint32(b[9:13], expSec)
		copy(b[13:], reply.Payload)
		return b
	}
	appendBlock := func(dst []byte, kind byte, body []byte) []byte {
		dst = append(dst, kind)
		dst = binary.BigEndian.AppendUint16(dst, uint16(len(body)))
		return append(dst, body...)
	}

	// Valid Spec 144 stream: DateTime (0x00) + unknown (0x7f) + LOCAL GarlicClove
	// + Termination (0x04) + Padding (0xfe).
	var valid []byte
	valid = appendBlock(valid, oneTimeReplyDateTimeBlock, []byte{0, 0, 0, 1})
	valid = appendBlock(valid, 0x7f, []byte{0xaa, 0xbb})
	valid = append(valid, buildCloveBlock()...)
	valid = appendBlock(valid, oneTimeReplyTerminationBlock, []byte{0})
	valid = appendBlock(valid, oneTimeReplyPaddingBlock, []byte{0, 0, 0})
	got, err := parseOneTimeReplyExistingSession(valid)
	if err != nil || got.Header.ID != reply.Header.ID || string(got.Payload) != string(reply.Payload) {
		t.Fatalf("parseOneTimeReplyExistingSession(valid TLV stream) = (%#v, %v)", got, err)
	}

	// Reject block after Padding.
	afterPad := appendBlock(append([]byte(nil), valid...), 0x7f, []byte{1})
	if _, err := parseOneTimeReplyExistingSession(afterPad); !errors.Is(err, ErrOneTimeReplyExistingSession) {
		t.Fatalf("block after Padding = %v, want ErrOneTimeReplyExistingSession", err)
	}

	// Reject non-Padding block after Termination.
	var afterTerm []byte
	afterTerm = append(afterTerm, buildCloveBlock()...)
	afterTerm = appendBlock(afterTerm, oneTimeReplyTerminationBlock, []byte{0})
	afterTerm = appendBlock(afterTerm, oneTimeReplyDateTimeBlock, []byte{0, 0, 0, 1})
	if _, err := parseOneTimeReplyExistingSession(afterTerm); !errors.Is(err, ErrOneTimeReplyExistingSession) {
		t.Fatalf("block after Termination = %v, want ErrOneTimeReplyExistingSession", err)
	}

	// Reject malformed Termination block (missing mandatory 1-byte reason code).
	var badTerm []byte
	badTerm = append(badTerm, buildCloveBlock()...)
	badTerm = appendBlock(badTerm, oneTimeReplyTerminationBlock, nil)
	if _, err := parseOneTimeReplyExistingSession(badTerm); !errors.Is(err, ErrOneTimeReplyExistingSession) {
		t.Fatalf("empty Termination = %v, want ErrOneTimeReplyExistingSession", err)
	}

	// Reject duplicate GarlicClove block.
	dupClove := append(buildCloveBlock(), buildCloveBlock()...)
	if _, err := parseOneTimeReplyExistingSession(dupClove); !errors.Is(err, ErrOneTimeReplyExistingSession) {
		t.Fatalf("duplicate clove = %v, want ErrOneTimeReplyExistingSession", err)
	}

	// Reject malformed DateTime block (len != 4).
	badDT := append(appendBlock(nil, oneTimeReplyDateTimeBlock, []byte{1, 2}), buildCloveBlock()...)
	if _, err := parseOneTimeReplyExistingSession(badDT); !errors.Is(err, ErrOneTimeReplyExistingSession) {
		t.Fatalf("malformed DateTime = %v, want ErrOneTimeReplyExistingSession", err)
	}
}
