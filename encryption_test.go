package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
	"time"
)

const (
	testPassword = "0123456789abcdef0123456789abcdef"
	testID       = "ceid8micnjmqu3i77sf0"
)

func mustEncrypt(t testing.TB, password, id string, plaintext []byte) []byte {
	t.Helper()
	blob, err := Encrypt(context.Background(), password, id, plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	return blob
}

func requireErrDecrypt(t testing.TB, password, id string, blob []byte) {
	t.Helper()
	got, err := Decrypt(context.Background(), password, id, blob)
	if !errors.Is(err, ErrDecrypt) {
		t.Errorf("got error %v, want ErrDecrypt", err)
	}
	if got != nil {
		t.Errorf("got plaintext %q along with an error", got)
	}
}

// legacyBlob builds the format independently of the production helpers.
func legacyBlob(t testing.TB, password string, noncePrefix, plaintext []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher([]byte(password))
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	copy(nonce, noncePrefix)
	return gcm.Seal(nonce, nonce, plaintext, nil)
}

func TestRoundTrip(t *testing.T) {
	for name, tc := range map[string]struct {
		password  string
		plaintext []byte
	}{
		"text":           {testPassword, []byte("hello")},
		"nil":            {testPassword, nil},
		"empty":          {testPassword, []byte{}},
		"non-ASCII":      {"пароль-رمز-🔑", []byte("سلام, здравствуй, 你好 🌍")},
		"binary":         {testPassword, []byte{0, 0xff, 0xfe, 0}},
		"short password": {"x", []byte("hello")},
		"empty password": {"", []byte("hello")},
	} {
		t.Run(name, func(t *testing.T) {
			blob := mustEncrypt(t, tc.password, testID, tc.plaintext)
			if !bytes.HasPrefix(blob, []byte("incase\x02")) {
				t.Errorf("blob starts with %q, want the version 2 header", blob[:7])
			}
			if want := 7 + 16 + 12 + len(tc.plaintext) + 16; len(blob) != want {
				t.Errorf("blob is %d bytes, want %d", len(blob), want)
			}
			got, err := Decrypt(context.Background(), tc.password, testID, blob)
			if err != nil {
				t.Fatalf("Decrypt: %v", err)
			}
			if !bytes.Equal(got, tc.plaintext) {
				t.Errorf("got %q, want %q", got, tc.plaintext)
			}
		})
	}
}

func TestEncryptIsRandomized(t *testing.T) {
	a := mustEncrypt(t, testPassword, testID, []byte("hello"))
	b := mustEncrypt(t, testPassword, testID, []byte("hello"))
	if bytes.Equal(a[7:23], b[7:23]) {
		t.Error("salt reused")
	}
	if bytes.Equal(a[23:35], b[23:35]) {
		t.Error("nonce reused")
	}
	if bytes.Equal(a[35:], b[35:]) {
		t.Error("identical ciphertexts")
	}
}

func TestDecryptRejects(t *testing.T) {
	blob := mustEncrypt(t, testPassword, testID, []byte("hello"))

	t.Run("wrong password", func(t *testing.T) {
		requireErrDecrypt(t, "f"+testPassword[1:], testID, blob)
	})
	t.Run("wrong password of non-AES length", func(t *testing.T) {
		requireErrDecrypt(t, "wrong", testID, blob)
	})
	t.Run("wrong id", func(t *testing.T) {
		requireErrDecrypt(t, testPassword, "ceid8micnjmqu3i77sf1", blob)
	})

	for name, offset := range map[string]int{
		"header":         0,
		"header version": 6,
		"salt":           7,
		"nonce":          23,
		"ciphertext":     35,
		"tag":            len(blob) - 1,
	} {
		t.Run("altered "+name, func(t *testing.T) {
			altered := bytes.Clone(blob)
			altered[offset] ^= 1
			requireErrDecrypt(t, testPassword, testID, altered)
		})
	}
}

func TestDecryptTruncated(t *testing.T) {
	blob := mustEncrypt(t, testPassword, testID, []byte("hello"))

	const minLen = 7 + 16 + 12 + 16
	for n := range minLen {
		requireErrDecrypt(t, testPassword, testID, blob[:n])
	}
	// Each of these costs an Argon2 run.
	for _, n := range []int{minLen, len(blob) - 1} {
		requireErrDecrypt(t, testPassword, testID, blob[:n])
	}

	legacy := legacyBlob(t, testPassword, []byte{0}, []byte("hello"))
	for n := range legacy {
		requireErrDecrypt(t, testPassword, testID, legacy[:n])
	}
}

func TestDecryptLegacy(t *testing.T) {
	header := []byte("incase\x02")
	long := bytes.Repeat([]byte("legacy "), 10)

	for name, tc := range map[string]struct {
		password    string
		noncePrefix []byte
		plaintext   []byte
	}{
		"16 byte password":         {testPassword[:16], []byte{0}, long},
		"24 byte password":         {testPassword[:24], []byte{0}, long},
		"32 byte password":         {testPassword, []byte{0}, long},
		"empty plaintext":          {testPassword, []byte{0}, nil},
		"nonce starts with header": {testPassword, header, long},
		"nonce starts with header, too short for version 2": {testPassword, header, []byte("hi")},
	} {
		t.Run(name, func(t *testing.T) {
			blob := legacyBlob(t, tc.password, tc.noncePrefix, tc.plaintext)
			got, err := Decrypt(context.Background(), tc.password, testID, blob)
			if err != nil {
				t.Fatalf("Decrypt: %v", err)
			}
			if !bytes.Equal(got, tc.plaintext) {
				t.Errorf("got %q, want %q", got, tc.plaintext)
			}
		})
	}

	blob := legacyBlob(t, testPassword, []byte{0}, long)
	for name, password := range map[string]string{
		"wrong password": "f" + testPassword[1:],
		"wrong length":   testPassword[:31],
		"empty password": "",
	} {
		t.Run(name, func(t *testing.T) {
			requireErrDecrypt(t, password, testID, blob)
		})
	}
}

func TestContextWhileSlotsAreTaken(t *testing.T) {
	blob := mustEncrypt(t, testPassword, testID, []byte("hello"))

	for range cap(kdfSlots) {
		kdfSlots <- struct{}{}
	}
	defer func() {
		for range cap(kdfSlots) {
			<-kdfSlots
		}
	}()

	for name, call := range map[string]func(context.Context) error{
		"Encrypt": func(ctx context.Context) error {
			_, err := Encrypt(ctx, testPassword, testID, []byte("hello"))
			return err
		},
		"Decrypt": func(ctx context.Context) error {
			_, err := Decrypt(ctx, testPassword, testID, blob)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- call(ctx) }()

			select {
			case err := <-done:
				t.Fatalf("returned %v without a free slot", err)
			case <-time.After(50 * time.Millisecond):
			}

			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) || errors.Is(err, ErrDecrypt) {
					t.Errorf("got %v, want context.Canceled", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("still waiting after cancellation")
			}
		})
	}
}

func TestCancelledContextWithFreeSlots(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// Repeated because select picks at random when both cases are ready.
	for range 20 {
		if _, err := Encrypt(ctx, testPassword, testID, nil); !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want context.Canceled", err)
		}
	}
}

func BenchmarkDeriveKey(b *testing.B) {
	salt := make([]byte, saltSize)
	for b.Loop() {
		if _, err := deriveKey(context.Background(), testPassword, salt); err != nil {
			b.Fatal(err)
		}
	}
}

func FuzzSealOpen(f *testing.F) {
	f.Add([]byte("key"), []byte("aad"), []byte("hello"), []byte("incase\x02"))
	f.Add([]byte{}, []byte{}, []byte{}, []byte{})
	f.Add([]byte("k"), []byte("id"), []byte("سلام"), bytes.Repeat([]byte{0}, 28))

	f.Fuzz(func(t *testing.T, keySeed, aad, plaintext, junk []byte) {
		key := sha256.Sum256(keySeed)

		sealed, err := seal(key[:], aad, plaintext)
		if err != nil {
			t.Fatalf("seal: %v", err)
		}
		got, err := open(key[:], aad, sealed)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Errorf("got %q, want %q", got, plaintext)
		}

		if _, err := open(key[:], append(bytes.Clone(aad), 0), sealed); !errors.Is(err, ErrDecrypt) {
			t.Errorf("altered aad: got %v, want ErrDecrypt", err)
		}
		if _, err := open(key[:], aad, junk); !errors.Is(err, ErrDecrypt) {
			t.Errorf("junk: got %v, want ErrDecrypt", err)
		}
		sealed[len(junk)%len(sealed)] ^= 1
		if _, err := open(key[:], aad, sealed); !errors.Is(err, ErrDecrypt) {
			t.Errorf("altered: got %v, want ErrDecrypt", err)
		}
	})
}
