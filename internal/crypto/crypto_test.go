package crypto

import (
	"testing"
)

func TestEncryptDecrypt_RoundTrip(t *testing.T) {
	key := []byte("this-is-a-very-secret-key-32byte")
	plaintext := "secret message 123"

	encrypted, err := Encrypt(plaintext, key)
	if err != nil {
		t.Fatalf("unexpected error encrypting: %v", err)
	}

	decrypted, err := Decrypt(encrypted, key)
	if err != nil {
		t.Fatalf("unexpected error decrypting: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("expected %s, got %s", plaintext, decrypted)
	}
}

func TestDecrypt_WrongKeyFails(t *testing.T) {
	key1 := []byte("this-is-a-very-secret-key-32byte")
	key2 := []byte("another-key-that-is-32-bytes-lng")
	plaintext := "test"

	encrypted, err := Encrypt(plaintext, key1)
	if err != nil {
		t.Fatalf("unexpected error encrypting: %v", err)
	}

	_, err = Decrypt(encrypted, key2)
	if err == nil {
		t.Error("expected error decrypting with wrong key, got nil")
	}
}

func TestDecrypt_BadInput(t *testing.T) {
	key := []byte("this-is-a-very-secret-key-32byte")

	// Invalid base64
	_, err := Decrypt("not-valid-base64!@#$", key)
	if err == nil {
		t.Error("expected error for bad base64, got nil")
	}

	// Short data (less than nonceSize)
	_, err = Decrypt("YQ==", key) // "a" in base64
	if err == nil {
		t.Error("expected error for short data, got nil")
	}
}

func TestEncrypt_EmptyString(t *testing.T) {
	key := []byte("this-is-a-very-secret-key-32byte")
	encrypted, err := Encrypt("", key)
	if err != nil {
		t.Fatalf("unexpected error encrypting empty string: %v", err)
	}

	decrypted, err := Decrypt(encrypted, key)
	if err != nil {
		t.Fatalf("unexpected error decrypting empty string: %v", err)
	}

	if decrypted != "" {
		t.Errorf("expected empty string, got %s", decrypted)
	}
}

func TestEncrypt_ShortKey(t *testing.T) {
	badKey := []byte("short")
	_, err := Encrypt("test", badKey)
	if err == nil {
		t.Error("expected error with short key, got nil")
	}

	_, err = Decrypt("test", badKey)
	if err == nil {
		t.Error("expected error with short key, got nil")
	}
}
