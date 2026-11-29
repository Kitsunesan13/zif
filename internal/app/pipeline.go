// Package app wires the building blocks together into the compress-and-seal
// and open-and-extract workflows used by the command line.
package app

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/kitsunesan13/zif/internal/archive"
	"github.com/kitsunesan13/zif/internal/e27"
	"github.com/kitsunesan13/zif/internal/term"
)

func randomStem() (string, error) {
	b := make([]byte, 8)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func isInside(child, parent string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)))
}

func compressItem(srcPath, destDir, keyTarget string, password []byte) (vaultPath, keyPath string, err error) {
	absSrc, err := filepath.Abs(srcPath)
	if err != nil {
		return "", "", err
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return "", "", err
	}
	if isInside(absDest, absSrc) {
		return "", "", errors.New("destination must not be inside the source")
	}

	stem, err := randomStem()
	if err != nil {
		return "", "", err
	}
	vPath := filepath.Join(absDest, stem+e27.VaultExt)

	var kPath string
	switch {
	case strings.HasSuffix(strings.ToLower(keyTarget), ".txt"):
		kPath, err = filepath.Abs(keyTarget)
	case keyTarget != "":
		var keyDir string
		keyDir, err = filepath.Abs(keyTarget)
		kPath = filepath.Join(keyDir, stem+e27.KeyExt)
	default:
		kPath = filepath.Join(absDest, stem+e27.KeyExt)
	}
	if err != nil {
		return "", "", err
	}
	if isInside(kPath, absSrc) {
		return "", "", errors.New("key file must not be inside the source")
	}

	if err := os.MkdirAll(absDest, 0755); err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(filepath.Dir(kPath), 0755); err != nil {
		return "", "", err
	}

	var created []string
	var f *os.File
	defer func() {
		if err != nil {
			if f != nil {
				f.Close()
			}
			for _, p := range created {
				os.Remove(p)
			}
		}
	}()

	key, err := e27.GenerateKey()
	if err != nil {
		return "", "", err
	}

	kf, err := os.OpenFile(kPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", "", err
	}
	created = append(created, kPath)
	if _, err = kf.WriteString(key.Text()); err != nil {
		kf.Close()
		return "", "", err
	}
	if err = kf.Close(); err != nil {
		return "", "", err
	}

	if _, statErr := os.Lstat(vPath); statErr == nil {
		return "", "", fmt.Errorf("refusing to overwrite existing file: %s", vPath)
	}
	tmpPath := vPath + ".tmp"
	f, err = os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return "", "", err
	}
	created = append(created, tmpPath)

	enc, err := e27.NewEncWriter(f, password, key)
	if err != nil {
		return "", "", fmt.Errorf("encryption failed: %v", err)
	}
	if err = archive.Zip(absSrc, enc); err != nil {
		return "", "", fmt.Errorf("compression failed: %v", err)
	}
	if err = enc.Close(); err != nil {
		return "", "", fmt.Errorf("encryption failed: %v", err)
	}
	if err = f.Sync(); err != nil {
		return "", "", err
	}
	if err = f.Close(); err != nil {
		return "", "", err
	}
	if err = os.Rename(tmpPath, vPath); err != nil {
		return "", "", err
	}
	return vPath, kPath, nil
}

func decompressSingleFile(archivePath, destDir string, password []byte, key *e27.KeyConfig) error {
	v, err := e27.OpenVault(archivePath, password, key)
	if err != nil {
		return fmt.Errorf("decryption failed: %v", err)
	}
	defer v.Close()
	if err := archive.Unzip(v, v.Size(), destDir); err != nil {
		return fmt.Errorf("extraction failed: %v", err)
	}
	return nil
}

func vaultStem(path string) string {
	return strings.TrimSuffix(filepath.Base(path), e27.VaultExt)
}

func resolveKey(vaultPath, keyArg string) (*e27.KeyConfig, error) {
	if keyArg == "" {
		return pasteKey()
	}
	path := keyArg
	if st, err := os.Stat(path); err == nil && st.IsDir() {
		path = filepath.Join(path, vaultStem(vaultPath)+e27.KeyExt)
	}
	return e27.LoadKeyFile(path)
}

func pasteKey() (*e27.KeyConfig, error) {
	fmt.Fprintln(os.Stderr, "No -k given. Paste the key block (BEGIN ... END), then press Enter:")
	var sb strings.Builder
	for {
		line, err := term.Stdin.ReadString('\n')
		sb.WriteString(line)
		if strings.TrimSpace(line) == e27.KeyEnd || err != nil {
			break
		}
	}
	return e27.ParseKey(sb.String())
}
