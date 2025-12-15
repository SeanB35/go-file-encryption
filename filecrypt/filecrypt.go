package filecrypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/pbkdf2"
)

const (
	NonceSize  = 12
	SaltSize   = 32
	KeyLen     = 32
	Iterations = 4096
)

func Encrypt(source string, password []byte) {
	if _, err := os.Stat(source); os.IsNotExist(err) {
		panic(err.Error())
	}
	srcFile, err := os.Open(source)
	if err != nil {
		panic(err.Error())
	}
	defer srcFile.Close()

	plaintext, err := io.ReadAll(srcFile)
	if err != nil {
		panic(err.Error())
	}

	salt := make([]byte, SaltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		panic(fmt.Errorf("failed to generate salt: %w", err))
	}

	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		panic(fmt.Errorf("failed to generate nonce: %w", err))
	}

	dk := pbkdf2.Key(password, salt, Iterations, KeyLen, sha1.New)

	block, err := aes.NewCipher(dk)
	if err != nil {
		panic(fmt.Errorf("failed to create cipher block: %w", err))
	}
	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(fmt.Errorf("failed to create GCM: %w", err))
	}

	ciphertext := aesgcm.Seal(nil, nonce, plaintext, nil)

	ciphertext = append(ciphertext, nonce...)
	ciphertext = append(ciphertext, salt...)

	dstFile, err := os.Create(source)
	if err != nil {
		panic(err.Error())
	}
	defer dstFile.Close()

	_, err = dstFile.Write(ciphertext)
	if err != nil {
		panic(err.Error())
	}
}

// Decrypt decrypts the file at the source path using the provided password.
func Decrypt(source string, password []byte) {
	if _, err := os.Stat(source); err != nil {
		panic(err.Error())
	}
	srcFile, err := os.Open(source)
	if err != nil {
		panic(err.Error())
	}
	defer srcFile.Close()

	ciphertextFull, err := io.ReadAll(srcFile)
	if err != nil {
		panic(err.Error())
	}

	totalSuffixLength := NonceSize + SaltSize
	if len(ciphertextFull) < totalSuffixLength {
		panic("invalid file format: ciphertext too short")
	}

	saltStart := len(ciphertextFull) - SaltSize

	nonceStart := saltStart - NonceSize

	nonce := ciphertextFull[nonceStart:saltStart]
	salt := ciphertextFull[saltStart:]

	ciphertext := ciphertextFull[:nonceStart]

	dk := pbkdf2.Key(password, salt, Iterations, KeyLen, sha1.New)

	block, err := aes.NewCipher(dk)
	if err != nil {
		panic(fmt.Errorf("failed to create cipher block: %w", err))
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(fmt.Errorf("failed to create GCM: %w", err))
	}

	plaintext, err := aesgcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {

		panic(fmt.Errorf("decryption failed: invalid password or corrupted data: %w", err))
	}

	dstFile, err := os.Create(source)
	if err != nil {
		panic(err.Error())
	}
	defer dstFile.Close()

	_, err = dstFile.Write(plaintext)
	if err != nil {
		panic(err.Error())
	}
}
