package rice

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

// EcdhKeyPair is an X25519 ephemeral key pair.
type EcdhKeyPair struct {
	PublicKey  [X25519KeyLength]byte
	privateKey *ecdh.PrivateKey
}

// GenerateEcdhKeyPair generates an X25519 ephemeral key pair.
func GenerateEcdhKeyPair() (*EcdhKeyPair, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pair := &EcdhKeyPair{privateKey: key}
	copy(pair.PublicKey[:], key.PublicKey().Bytes())
	return pair, nil
}

// DeriveSharedSecret computes the X25519 shared secret.
func DeriveSharedSecret(peerPublic [X25519KeyLength]byte, pair *EcdhKeyPair) ([X25519KeyLength]byte, error) {
	var shared [X25519KeyLength]byte
	peer, err := ecdh.X25519().NewPublicKey(peerPublic[:])
	if err != nil {
		return shared, err
	}
	secret, err := pair.privateKey.ECDH(peer)
	if err != nil {
		return shared, err
	}
	if isAllZero(secret) {
		return shared, errors.New("rice: all-zero shared secret")
	}
	copy(shared[:], secret)
	return shared, nil
}

// hkdfDerive derives output of the given length.
func hkdfDerive(shared [X25519KeyLength]byte, clientNonce, serverNonce [NonceLength]byte,
	info string, length int) []byte {
	salt := append(append([]byte{}, clientNonce[:]...), serverNonce[:]...)
	prk, err := hkdf.Extract(sha256.New, shared[:], salt)
	if err != nil {
		panic(err)
	}
	reader, err := hkdf.Expand(sha256.New, prk, info, length)
	if err != nil {
		panic(err)
	}
	return reader
}

// HkdfDeriveKey derives the 32-byte AEAD key.
func HkdfDeriveKey(shared [X25519KeyLength]byte, clientNonce, serverNonce [NonceLength]byte) [DerivedKeyLength]byte {
	var key [DerivedKeyLength]byte
	copy(key[:], hkdfDerive(shared, clientNonce, serverNonce, "ndn-rice/1", DerivedKeyLength))
	return key
}

// HkdfDeriveNonce derives the fixed 12-byte GCM nonce.
func HkdfDeriveNonce(shared [X25519KeyLength]byte, clientNonce, serverNonce [NonceLength]byte) [GCMNonceLength]byte {
	var nonce [GCMNonceLength]byte
	copy(nonce[:], hkdfDerive(shared, clientNonce, serverNonce, "ndn-rice/1-nonce", GCMNonceLength))
	return nonce
}

// AesGcmEncrypt returns ciphertext || tag(16B).
func AesGcmEncrypt(key [DerivedKeyLength]byte, nonce [GCMNonceLength]byte,
	aad, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce[:], plaintext, aad), nil
}

// AesGcmDecrypt decrypts ciphertext || tag(16B).
func AesGcmDecrypt(key [DerivedKeyLength]byte, nonce [GCMNonceLength]byte,
	aad, ciphertextAndTag []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nonce[:], ciphertextAndTag, aad)
	if err != nil {
		return nil, errors.New("rice: AES-GCM decrypt failed (bad tag or tampered)")
	}
	return plaintext, nil
}

func isAllZero(data []byte) bool {
	for _, b := range data {
		if b != 0 {
			return false
		}
	}
	return true
}
