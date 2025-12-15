package main

import (
	"bytes"
	"fmt"
	"os"

	"github.com/seanb35/go-file-encryption/filecrypt"
	"golang.org/x/term"
)

func main() {
	if len(os.Args) < 2 {
		printHelp()
		os.Exit(0)
	}
	function := os.Args[1]
	switch function {
	case "help":
		printHelp()
	case "encrypt":
		encryptHandle()
	case "decrypt":
		decryptHandle()
	default:
		fmt.Println("Error: Invalid command. Run 'help' for usage.")
		os.Exit(1)
	}
}

func printHelp() {
	fmt.Println("File Encryption Utility")
	fmt.Println("Simple file encrypter for your day-to-day needs")
	fmt.Println("")
	fmt.Println("Usage:")
	fmt.Println("")
	fmt.Println("\tgo run . <command> /path/to/your/file")
	fmt.Println("")
	fmt.Println("Commands:")
	fmt.Println("")
	fmt.Println("\t encrypt\tEncrypts a file given a password")
	fmt.Println("\t decrypt\tTries to decrypt a file using a password")
	fmt.Println("\t help\t\tDisplays help text")
	fmt.Println("")
}

func encryptHandle() {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "\nEncryption FAILED: %v\n", r)
			os.Exit(1)
		}
	}()

	if len(os.Args) < 3 {
		fmt.Println("Missing the path to the file. For more info, run 'go run . help'")
		os.Exit(1)
	}
	file := os.Args[2]

	if !validateFile(file) {
		fmt.Fprintf(os.Stderr, "Error: File not found at path: %s\n", file)
		os.Exit(1)
	}

	password := getPassword()

	fmt.Println("\nEncrypting...")
	filecrypt.Encrypt(file, password)
	fmt.Println("File successfully protected.")
}

func decryptHandle() {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "\nDecryption FAILED: %v\n", r)
			os.Exit(1)
		}
	}()

	if len(os.Args) < 3 {
		fmt.Println("Missing the path to the file. For more info, run 'go run . help'")
		os.Exit(1)
	}
	file := os.Args[2]

	if !validateFile(file) {
		fmt.Fprintf(os.Stderr, "Error: File not found at path: %s\n", file)
		os.Exit(1)
	}

	fmt.Print("Enter password: ")
	password, err := term.ReadPassword(int(os.Stdin.Fd()))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading password: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("\nDecrypting...")

	filecrypt.Decrypt(file, password)
	fmt.Println("File successfully decrypted.")
}

func getPassword() []byte {
	fmt.Print("Enter password: ")
	password, err := term.ReadPassword(int(os.Stdin.Fd()))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading password: %v\n", err)
		os.Exit(1)
	}

	fmt.Print("\nConfirm Password: ")
	password2, err := term.ReadPassword(int(os.Stdin.Fd()))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading confirmation password: %v\n", err)
		os.Exit(1)
	}

	if !validatePassword(password, password2) {
		fmt.Print("\nPasswords do not match. Please try again.\n")
		return getPassword()
	}
	return password
}

func validatePassword(password1, password2 []byte) bool {
	return bytes.Equal(password1, password2)
}

func validateFile(file string) bool {
	_, err := os.Stat(file)
	if os.IsNotExist(err) {
		return false
	}
	return true
}
