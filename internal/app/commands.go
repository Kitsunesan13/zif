package app

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kitsunesan13/zif/internal/e27"
	"github.com/Kitsunesan13/zif/internal/secret"
	"github.com/Kitsunesan13/zif/internal/term"
)

// PrintHelp prints the usage text.
func PrintHelp() {
	fmt.Println("ZIF - ZIF Is File-vault")
	fmt.Println("Simple CLI File Compression & Enigma Encryption Tool")
	fmt.Println("\nUsage:")
	fmt.Println("  zif -c <file_or_dir> -o <output_dir> [-k <key_dir | key_file.txt>]")
	fmt.Println("      Compress + encrypt -> 1 .zif vault + 1 random Enigma key file (.zifkey.txt)")
	fmt.Println("  zif -d <vault | dir> -o <output_dir> [-k <key_file.txt | key_dir>]")
	fmt.Println("      Decrypt + decompress one vault, or every .zif inside a folder")
	fmt.Println("\nThe password is asked interactively by the tool (hidden while typing).")
	fmt.Println("The key file is random for every vault, even with the same password.")
	fmt.Println("Keep it SEPARATE from the vault: without it (and the password) there is no recovery.")
	fmt.Println("The key is never searched automatically. On -d give it with -k;")
	fmt.Println("for a single vault without -k you can paste the key block into the terminal.")
	fmt.Println("For a folder of vaults, -k <key_folder> is required.")
	fmt.Println("Extraction never overwrites existing files and never follows symlinks:")
	fmt.Println("use an empty (or new) output folder.")
	fmt.Println("\nOptions:")
	fmt.Println("  -c, --compress     Compress + encrypt")
	fmt.Println("  -d, --decompress   Decrypt + decompress")
	fmt.Println("  -o, --output       Output directory")
	fmt.Println("  -k, --key          Key file / key folder (see usage)")
	fmt.Println("  -t, --selftest     Run the built-in cipher sanity tests")
	fmt.Println("  -h, --help         Show help")
	fmt.Println("\nThe file or folder to process is given directly, e.g.: zif -c photo.jpg -o ./vault")
}

func report(path string) {
	if st, err := os.Stat(path); err == nil {
		fmt.Printf("  -> %s (%d bytes)\n", path, st.Size())
	} else {
		fmt.Printf("  -> %s\n", path)
	}
}

// Compress compresses and encrypts src into one vault inside dest.
func Compress(src, dest, keyTarget string, password []byte) error {
	fmt.Printf("Compressing '%s' into 1 vault...\n", src)
	vault, key, err := compressItem(src, dest, keyTarget, password)
	if err != nil {
		return err
	}
	fmt.Println("Vault:")
	report(vault)
	if sum, err := fileSHA256(vault); err == nil {
		fmt.Printf("  SHA-256: %s  %s\n", sum, filepath.Base(vault))
		fmt.Println("  (same value as `sha256sum` prints; the vault also checks itself on open)")
	}
	fmt.Println("Key file (random Enigma configuration):")
	report(key)
	if k, err := e27.LoadKeyFile(key); err == nil {
		fmt.Printf("  Key ID: %s  (stored in the vault; used to match vault and key)\n", k.ID())
	}
	fmt.Println("\nKeep the key file SEPARATE from the vault. Without it the vault cannot be opened.")
	fmt.Println("Done.")
	return nil
}

// Decompress decrypts and unpacks one vault, or every vault in a folder.
func Decompress(src, dest, keyArg string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}

	if !info.IsDir() {
		key, err := resolveKey(src, keyArg)
		if err != nil {
			return err
		}
		password, err := term.AskPassword(false)
		if err != nil {
			return err
		}
		defer secret.Wipe(password)
		fmt.Printf("Decompressing file '%s'...\n", src)
		if err := decompressSingleFile(src, dest, password, key); err != nil {
			return err
		}
		fmt.Println("\nDecryption & Decompression Completed Successfully!")
		return nil
	}

	if keyArg == "" {
		return errors.New("when decompressing a folder, -k <key_folder> is required")
	}
	st, err := os.Stat(keyArg)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return errors.New("when decompressing a folder, -k must be a folder with the key files")
	}
	keyDir := keyArg

	password, err := term.AskPassword(false)
	if err != nil {
		return err
	}
	defer secret.Wipe(password)
	fmt.Printf("Decompressing all archives inside folder '%s'...\n", src)
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	ok, failed := 0, 0
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, e27.VaultExt) {
			continue
		}
		key, err := e27.LoadKeyFile(filepath.Join(keyDir, vaultStem(n)+e27.KeyExt))
		if err == nil {
			err = decompressSingleFile(filepath.Join(src, n), dest, password, key)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "  [!] Failed %s: %v\n", n, err)
			failed++
			continue
		}
		fmt.Printf("  OK %s\n", n)
		ok++
	}
	fmt.Printf("\nDecompression finished: %d unpacked, %d failed.\n", ok, failed)
	if failed > 0 {
		return fmt.Errorf("%d archive(s) failed", failed)
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
