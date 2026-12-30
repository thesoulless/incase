package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
)

const (
	headerV2 = "incase\x02"
	saltSize = 16
	// gcmOverhead is the 12-byte nonce plus the 16-byte tag.
	gcmOverhead = 12 + 16

	argonTime      = 3
	argonMemoryKiB = 64 * 1024
	argonThreads   = 4
	keySize        = 32
)

var ErrDecrypt = errors.New("wrong password or corrupted data")

// kdfSlots bounds the memory used by concurrent key derivations. Peak use is
// several times slots * argonMemoryKiB, because freed blocks wait for the GC.
var kdfSlots = make(chan struct{}, 2)

// Encrypt returns header | salt | nonce | ciphertext | tag. The blob only
// decrypts under the same id.
func Encrypt(ctx context.Context, password, id string, plaintext []byte) ([]byte, error) {
	salt := make([]byte, saltSize)
	rand.Read(salt) // never returns an error

	key, err := deriveKey(ctx, password, salt)
	if err != nil {
		return nil, err
	}

	prefix := append([]byte(headerV2), salt...)
	sealed, err := seal(key, aadV2(prefix, id), plaintext)
	if err != nil {
		return nil, err
	}
	return append(prefix, sealed...), nil
}

// Decrypt returns ErrDecrypt when the blob can't be authenticated, and the
// context's error when ctx ends while waiting to derive the key.
func Decrypt(ctx context.Context, password, id string, blob []byte) ([]byte, error) {
	plaintext, err := decryptV2(ctx, password, id, blob)
	if !errors.Is(err, ErrDecrypt) {
		return plaintext, err
	}

	// Legacy blobs are nonce | ciphertext | tag, keyed with the raw password.
	// They are tried even when the header matches, because a random legacy
	// nonce can start with the same bytes.
	return open([]byte(password), nil, blob)
}

func decryptV2(ctx context.Context, password, id string, blob []byte) ([]byte, error) {
	const prefixSize = len(headerV2) + saltSize
	if !bytes.HasPrefix(blob, []byte(headerV2)) || len(blob) < prefixSize+gcmOverhead {
		return nil, ErrDecrypt
	}

	prefix := blob[:prefixSize]
	key, err := deriveKey(ctx, password, prefix[len(headerV2):])
	if err != nil {
		return nil, err
	}
	return open(key, aadV2(prefix, id), blob[prefixSize:])
}

func aadV2(prefix []byte, id string) []byte {
	return append(bytes.Clone(prefix), id...)
}

func deriveKey(ctx context.Context, password string, salt []byte) ([]byte, error) {
	// select picks at random when a slot is free and ctx is already done.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case kdfSlots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-kdfSlots }()

	return argon2.IDKey([]byte(password), salt, argonTime, argonMemoryKiB, argonThreads, keySize), nil
}

// seal returns nonce | ciphertext | tag.
func seal(key, aad, plaintext []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nil, plaintext, aad), nil
}

// open reverses seal. Any failure, including a key that isn't 16, 24 or 32
// bytes, is ErrDecrypt.
func open(key, aad, sealed []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, ErrDecrypt
	}
	plaintext, err := gcm.Open(nil, nil, sealed, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}
	gcm, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}
	return gcm, nil
}
