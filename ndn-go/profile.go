// Package rice implements the RICE (Remote Method Invocation in ICN) protocol
// for NDN, wire profile NDN-RICE/1 (draft-kutscher-icnrg-rice-00).
//
// It runs on forwarders that implement Reflexive Forwarding
// (draft-irtf-icnrg-reflexive-forwarding): the RICE client's I1 is a Trigger
// Interest carrying a Reflexive Name Prefix, and the server's I2 is a
// Reflexive Interest routed back along the template PIT entry.
package rice

import (
	"crypto/rand"
	"encoding/base64"

	enc "github.com/named-data/ndnd/std/encoding"
)

// NDN-RICE/1 profile constants.
const (
	// ProfileVersion is the wire profile version byte.
	ProfileVersion = 1

	// ContentTypeThunkUpdate is the ContentType of a thunk "not ready yet"
	// update Data packet.
	ContentTypeThunkUpdate = 1026

	NonceLength      = 16
	X25519KeyLength  = 32
	DerivedKeyLength = 32
	GCMNonceLength   = 12
	GCMTagLength     = 16

	// ReflexiveComponentType is the NDN-RF/1 ReflexiveNameComponent type.
	ReflexiveComponentType = 59

	// FlagECDH: X25519 ephemeral key present (ECDH requested).
	FlagECDH = 0x01
	// FlagEncryptedParams: D2 parameters are AEAD-encrypted.
	FlagEncryptedParams = 0x02

	// DefaultReflexivePrefixLength is the default RNP length (128 bits).
	DefaultReflexivePrefixLength = 16
)

// HandshakeRecord is carried in the "h=" component of I1.
type HandshakeRecord struct {
	Flags       uint8
	ClientNonce [NonceLength]byte
	ClientKey   [X25519KeyLength]byte // valid iff Flags&FlagECDH != 0
}

func (r HandshakeRecord) HasEcdhKey() bool { return r.Flags&FlagECDH != 0 }

// I2Record is carried in the ApplicationParameters of I2.
type I2Record struct {
	Flags       uint8
	ServerNonce [NonceLength]byte
	ServerKey   [X25519KeyLength]byte // valid iff Flags&FlagECDH != 0
}

func (r I2Record) HasEcdhKey() bool { return r.Flags&FlagECDH != 0 }

// Param is a single input parameter.
type Param struct {
	Key   string
	Value []byte
}

// D1Payload is the D1 content: thunk name, estimated completion time, token.
type D1Payload struct {
	Flags      uint8
	ThunkName  enc.Name
	EstimateMs uint64
	Token      []byte
}

// ThunkUpdate is the content of a "not ready yet" Data packet.
type ThunkUpdate struct {
	EstimateMs uint64
}

// GenerateReflexivePrefix returns a fresh random RNP.
func GenerateReflexivePrefix() ([]byte, error) {
	value := make([]byte, DefaultReflexivePrefixLength)
	if _, err := rand.Read(value); err != nil {
		return nil, err
	}
	return value, nil
}

// MakeReflexiveComponent wraps an RNP in a ReflexiveNameComponent.
func MakeReflexiveComponent(rnp []byte) enc.Component {
	return enc.Component{Typ: ReflexiveComponentType, Val: rnp}
}

// MakeI1Name builds the I1 (Trigger Interest) name.
func MakeI1Name(methodPrefix enc.Name, record HandshakeRecord, rnp []byte) enc.Name {
	name := methodPrefix.Append(enc.Component{
		Typ: enc.TypeGenericNameComponent,
		Val: []byte("h=" + Base64urlEncode(EncodeHandshakeRecord(record))),
	})
	return name.Append(MakeReflexiveComponent(rnp))
}

// ParseI1Name parses the handshake record and RNP from an I1 name.
func ParseI1Name(name enc.Name) (HandshakeRecord, enc.Component, bool) {
	if len(name) < 2 {
		return HandshakeRecord{}, enc.Component{}, false
	}
	rnpComponent := name[len(name)-1]
	if rnpComponent.Typ != ReflexiveComponentType {
		return HandshakeRecord{}, enc.Component{}, false
	}
	hValue := string(name[len(name)-2].Val)
	if len(hValue) < 2 || hValue[:2] != "h=" {
		return HandshakeRecord{}, enc.Component{}, false
	}
	wire, err := Base64urlDecode(hValue[2:])
	if err != nil {
		return HandshakeRecord{}, enc.Component{}, false
	}
	record, ok := DecodeHandshakeRecord(wire)
	if !ok {
		return HandshakeRecord{}, enc.Component{}, false
	}
	return record, rnpComponent, true
}

// MakeI2Name builds the I2 (Reflexive Interest) name.
func MakeI2Name(rnpComponent enc.Component) enc.Name {
	return enc.Name{rnpComponent, {
		Typ: enc.TypeGenericNameComponent,
		Val: []byte("i2"),
	}}
}

// MakeThunkInterestName appends the token component if a token is given.
func MakeThunkInterestName(thunkName enc.Name, token []byte) enc.Name {
	if len(token) == 0 {
		return thunkName
	}
	return thunkName.Append(enc.Component{
		Typ: enc.TypeGenericNameComponent,
		Val: []byte("t=" + Base64urlEncode(token)),
	})
}

// StripThunkToken removes a trailing "t=" component.
func StripThunkToken(name enc.Name) enc.Name {
	if len(name) > 0 {
		last := name[len(name)-1]
		if len(last.Val) > 2 && string(last.Val[:2]) == "t=" {
			return name[:len(name)-1]
		}
	}
	return name
}

// ---- fixed-width little-endian-style (network byte order) helpers ----

func putU16(out []byte, offset int, v uint16) {
	out[offset] = byte(v >> 8)
	out[offset+1] = byte(v)
}

func getU16(in []byte) (uint16, bool) {
	if len(in) < 2 {
		return 0, false
	}
	return uint16(in[0])<<8 | uint16(in[1]), true
}

func putU32(out []byte, offset int, v uint32) {
	out[offset] = byte(v >> 24)
	out[offset+1] = byte(v >> 16)
	out[offset+2] = byte(v >> 8)
	out[offset+3] = byte(v)
}

func getU32(in []byte) (uint32, bool) {
	if len(in) < 4 {
		return 0, false
	}
	return uint32(in[0])<<24 | uint32(in[1])<<16 | uint32(in[2])<<8 | uint32(in[3]), true
}

func putU64(out []byte, offset int, v uint64) {
	for i := 0; i < 8; i++ {
		out[offset+i] = byte(v >> (8 * (7 - i)))
	}
}

func getU64(in []byte) (uint64, bool) {
	if len(in) < 8 {
		return 0, false
	}
	var v uint64
	for i := 0; i < 8; i++ {
		v = v<<8 | uint64(in[i])
	}
	return v, true
}

// ---- record/content encoding ----

// EncodeHandshakeRecord encodes [ver | flags | nonce | key?].
func EncodeHandshakeRecord(record HandshakeRecord) []byte {
	out := make([]byte, 2, 2+NonceLength+X25519KeyLength)
	out[0] = ProfileVersion
	out[1] = record.Flags
	out = append(out, record.ClientNonce[:]...)
	if record.HasEcdhKey() {
		out = append(out, record.ClientKey[:]...)
	}
	return out
}

// DecodeHandshakeRecord parses an encoded HandshakeRecord.
func DecodeHandshakeRecord(wire []byte) (HandshakeRecord, bool) {
	var record HandshakeRecord
	if len(wire) < 2 || wire[0] != ProfileVersion {
		return record, false
	}
	record.Flags = wire[1]
	rest := wire[2:]
	if len(rest) < NonceLength {
		return record, false
	}
	copy(record.ClientNonce[:], rest[:NonceLength])
	rest = rest[NonceLength:]
	if record.HasEcdhKey() {
		if len(rest) < X25519KeyLength {
			return record, false
		}
		copy(record.ClientKey[:], rest[:X25519KeyLength])
	}
	return record, true
}

// EncodeI2Record encodes [ver | flags | nonce | key?].
func EncodeI2Record(record I2Record) []byte {
	out := make([]byte, 2, 2+NonceLength+X25519KeyLength)
	out[0] = ProfileVersion
	out[1] = record.Flags
	out = append(out, record.ServerNonce[:]...)
	if record.HasEcdhKey() {
		out = append(out, record.ServerKey[:]...)
	}
	return out
}

// DecodeI2Record parses an encoded I2Record.
func DecodeI2Record(wire []byte) (I2Record, bool) {
	var record I2Record
	if len(wire) < 2 || wire[0] != ProfileVersion {
		return record, false
	}
	record.Flags = wire[1]
	rest := wire[2:]
	if len(rest) < NonceLength {
		return record, false
	}
	copy(record.ServerNonce[:], rest[:NonceLength])
	rest = rest[NonceLength:]
	if record.HasEcdhKey() {
		if len(rest) < X25519KeyLength {
			return record, false
		}
		copy(record.ServerKey[:], rest[:X25519KeyLength])
	}
	return record, true
}

// EncodeD2Content encodes [ver | flags | params...].
func EncodeD2Content(flags uint8, params []Param) []byte {
	out := []byte{ProfileVersion, flags}
	for _, param := range params {
		out = append(out, byte(len(param.Key)))
		out = append(out, param.Key...)
		buf := make([]byte, 4)
		putU32(buf, 0, uint32(len(param.Value)))
		out = append(out, buf...)
		out = append(out, param.Value...)
	}
	return out
}

// DecodeD2Content parses D2 content.
func DecodeD2Content(wire []byte) (uint8, []Param, bool) {
	if len(wire) < 2 || wire[0] != ProfileVersion {
		return 0, nil, false
	}
	flags := wire[1]
	rest := wire[2:]
	params := []Param{}
	for len(rest) > 0 {
		keyLen := int(rest[0])
		rest = rest[1:]
		if len(rest) < keyLen {
			return 0, nil, false
		}
		param := Param{Key: string(rest[:keyLen])}
		rest = rest[keyLen:]
		valueLen, ok := getU32(rest)
		if !ok {
			return 0, nil, false
		}
		rest = rest[4:]
		if len(rest) < int(valueLen) {
			return 0, nil, false
		}
		param.Value = append([]byte(nil), rest[:valueLen]...)
		rest = rest[valueLen:]
		params = append(params, param)
	}
	return flags, params, true
}

// EncodeD1Payload encodes [ver | flags | thunkLen | thunk | estimate | tokenLen | token].
func EncodeD1Payload(payload D1Payload) []byte {
	thunkWire := payload.ThunkName.Bytes()
	out := []byte{ProfileVersion, payload.Flags}
	buf := make([]byte, 2)
	putU16(buf, 0, uint16(len(thunkWire)))
	out = append(out, buf...)
	out = append(out, thunkWire...)
	buf8 := make([]byte, 8)
	putU64(buf8, 0, payload.EstimateMs)
	out = append(out, buf8...)
	buf2 := make([]byte, 2)
	putU16(buf2, 0, uint16(len(payload.Token)))
	out = append(out, buf2...)
	out = append(out, payload.Token...)
	return out
}

// DecodeD1Payload parses a D1 payload.
func DecodeD1Payload(wire []byte) (D1Payload, bool) {
	var payload D1Payload
	if len(wire) < 2 || wire[0] != ProfileVersion {
		return payload, false
	}
	payload.Flags = wire[1]
	rest := wire[2:]
	thunkLen, ok := getU16(rest)
	if !ok {
		return payload, false
	}
	rest = rest[2:]
	if len(rest) < int(thunkLen) {
		return payload, false
	}
	name, err := enc.NameFromBytes(rest[:thunkLen])
	if err != nil {
		return payload, false
	}
	payload.ThunkName = name
	rest = rest[thunkLen:]
	payload.EstimateMs, ok = getU64(rest)
	if !ok {
		return payload, false
	}
	rest = rest[8:]
	tokenLen, ok := getU16(rest)
	if !ok {
		return payload, false
	}
	rest = rest[2:]
	if len(rest) < int(tokenLen) {
		return payload, false
	}
	payload.Token = append([]byte(nil), rest[:tokenLen]...)
	return payload, true
}

// EncodeThunkUpdate encodes [ver | estimate].
func EncodeThunkUpdate(update ThunkUpdate) []byte {
	out := []byte{ProfileVersion}
	buf := make([]byte, 8)
	putU64(buf, 0, update.EstimateMs)
	return append(out, buf...)
}

// DecodeThunkUpdate parses a ThunkUpdate.
func DecodeThunkUpdate(wire []byte) (ThunkUpdate, bool) {
	var update ThunkUpdate
	if len(wire) < 1 || wire[0] != ProfileVersion {
		return update, false
	}
	var ok bool
	update.EstimateMs, ok = getU64(wire[1:])
	if !ok {
		return update, false
	}
	return update, true
}

// Base64urlEncode encodes with unpadded base64url.
func Base64urlEncode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

// Base64urlDecode decodes unpadded base64url.
func Base64urlDecode(text string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(text)
}
