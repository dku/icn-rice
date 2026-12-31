package rice

import (
	"testing"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/stretchr/testify/assert"
)

func TestHandshakeRecordRoundTrip(t *testing.T) {
	record := HandshakeRecord{Flags: FlagECDH}
	for i := range record.ClientNonce {
		record.ClientNonce[i] = byte(i)
	}
	for i := range record.ClientKey {
		record.ClientKey[i] = byte(255 - i)
	}
	wire := EncodeHandshakeRecord(record)
	assert.Equal(t, 1+1+16+32, len(wire))

	decoded, ok := DecodeHandshakeRecord(wire)
	assert.True(t, ok)
	assert.Equal(t, record, decoded)
	assert.True(t, decoded.HasEcdhKey())

	plain := HandshakeRecord{}
	for i := range plain.ClientNonce {
		plain.ClientNonce[i] = byte(i)
	}
	plainWire := EncodeHandshakeRecord(plain)
	assert.Equal(t, 1+1+16, len(plainWire))
	plainDecoded, ok := DecodeHandshakeRecord(plainWire)
	assert.True(t, ok)
	assert.False(t, plainDecoded.HasEcdhKey())

	_, ok = DecodeHandshakeRecord([]byte{0x99, 0x00, 0x01})
	assert.False(t, ok)
}

func TestD2ContentRoundTrip(t *testing.T) {
	params := []Param{
		{Key: "input", Value: []byte("hello")},
		{Key: "iterations", Value: []byte("100")},
	}
	wire := EncodeD2Content(0, params)
	flags, decoded, ok := DecodeD2Content(wire)
	assert.True(t, ok)
	assert.Equal(t, uint8(0), flags)
	assert.Equal(t, params, decoded)
}

func TestD1PayloadRoundTrip(t *testing.T) {
	payload := D1Payload{
		ThunkName:  enc.Name{{Typ: enc.TypeGenericNameComponent, Val: []byte("rice")}, {Typ: enc.TypeGenericNameComponent, Val: []byte("inv-42")}},
		EstimateMs: 1234,
		Token:      []byte{0xAA, 0xBB, 0xCC},
	}
	wire := EncodeD1Payload(payload)
	decoded, ok := DecodeD1Payload(wire)
	assert.True(t, ok)
	assert.Equal(t, payload, decoded)
}

func TestThunkUpdateRoundTrip(t *testing.T) {
	wire := EncodeThunkUpdate(ThunkUpdate{EstimateMs: 4711})
	decoded, ok := DecodeThunkUpdate(wire)
	assert.True(t, ok)
	assert.Equal(t, uint64(4711), decoded.EstimateMs)
}

func TestBase64url(t *testing.T) {
	data := []byte{0xfb, 0xff, 0x00, 0x01, 0x10}
	text := Base64urlEncode(data)
	back, err := Base64urlDecode(text)
	assert.NoError(t, err)
	assert.Equal(t, data, back)
}

func TestNaming(t *testing.T) {
	rnp := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	record := HandshakeRecord{Flags: FlagECDH}
	for i := range record.ClientNonce {
		record.ClientNonce[i] = byte(i)
	}
	for i := range record.ClientKey {
		record.ClientKey[i] = byte(i)
	}

	i1 := MakeI1Name(enc.Name{
		{Typ: enc.TypeGenericNameComponent, Val: []byte("rice")},
		{Typ: enc.TypeGenericNameComponent, Val: []byte("demo")},
	}, record, rnp)
	assert.Equal(t, ReflexiveComponentType, int(i1[len(i1)-1].Typ))

	parsed, rnpComponent, ok := ParseI1Name(i1)
	assert.True(t, ok)
	assert.Equal(t, record, parsed)
	assert.Equal(t, rnp, rnpComponent.Val)

	i2 := MakeI2Name(rnpComponent)
	assert.Equal(t, ReflexiveComponentType, int(i2[0].Typ))
	assert.Equal(t, "i2", string(i2[1].Val))

	// a plain method name must not parse
	_, _, ok = ParseI1Name(enc.Name{
		{Typ: enc.TypeGenericNameComponent, Val: []byte("rice")},
	})
	assert.False(t, ok)
}

func TestCrypto(t *testing.T) {
	alice, err := GenerateEcdhKeyPair()
	assert.NoError(t, err)
	bob, err := GenerateEcdhKeyPair()
	assert.NoError(t, err)

	shared1, err := DeriveSharedSecret(bob.PublicKey, alice)
	assert.NoError(t, err)
	shared2, err := DeriveSharedSecret(alice.PublicKey, bob)
	assert.NoError(t, err)
	assert.Equal(t, shared1, shared2)

	var clientNonce, serverNonce [NonceLength]byte
	for i := range clientNonce {
		clientNonce[i] = byte(i)
		serverNonce[i] = byte(255 - i)
	}
	assert.Equal(t,
		HkdfDeriveKey(shared1, clientNonce, serverNonce),
		HkdfDeriveKey(shared2, clientNonce, serverNonce))
	assert.Equal(t,
		HkdfDeriveNonce(shared1, clientNonce, serverNonce),
		HkdfDeriveNonce(shared2, clientNonce, serverNonce))

	key := HkdfDeriveKey(shared1, clientNonce, serverNonce)
	nonce := HkdfDeriveNonce(shared1, clientNonce, serverNonce)
	plaintext := []byte("secret")
	aad := []byte("aad")
	ct, err := AesGcmEncrypt(key, nonce, aad, plaintext)
	assert.NoError(t, err)
	assert.Equal(t, len(plaintext)+GCMTagLength, len(ct))
	pt, err := AesGcmDecrypt(key, nonce, aad, ct)
	assert.NoError(t, err)
	assert.Equal(t, plaintext, pt)

	// tampering must fail
	ct[0] ^= 0x01
	_, err = AesGcmDecrypt(key, nonce, aad, ct)
	assert.Error(t, err)
}
