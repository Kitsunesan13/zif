// Package term reads passwords and other secret lines from the terminal.
package term

import (
	"bufio"
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"

	"github.com/Kitsunesan13/zif/internal/secret"
)

// Stdin is the shared buffered reader for standard input.
var Stdin = bufio.NewReader(os.Stdin)

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func disableEcho() (restore func(), err error) {
	run := func(arg string) error {
		cmd := exec.Command("stty", arg)
		cmd.Stdin = os.Stdin
		return cmd.Run()
	}
	if err := run("-echo"); err != nil {
		return nil, err
	}
	return func() { run("echo") }, nil
}

func readPasswordWindows() ([]byte, error) {
	script := `$p = Read-Host -AsSecureString; ` +
		`$b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($p); ` +
		`try { $s = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) } ` +
		`finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }; ` +
		`[Console]::Out.Write([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($s)))`
	var out bytes.Buffer
	cmd := exec.Command("powershell", "-NoProfile", "-Command", script)
	cmd.Stdin = os.Stdin
	cmd.Stderr = os.Stderr
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		secret.Wipe(out.Bytes())
		return nil, err
	}
	enc := bytes.TrimSpace(out.Bytes())
	raw := make([]byte, base64.StdEncoding.DecodedLen(len(enc)))
	n, err := base64.StdEncoding.Decode(raw, enc)
	secret.Wipe(out.Bytes())
	if err != nil {
		secret.Wipe(raw)
		return nil, err
	}
	pw := make([]byte, n)
	copy(pw, raw[:n])
	secret.Wipe(raw)
	return pw, nil
}

func appendSecret(dst, src []byte) []byte {
	if len(dst)+len(src) > cap(dst) {
		nd := make([]byte, len(dst), 2*(len(dst)+len(src))+64)
		copy(nd, dst)
		secret.Wipe(dst[:cap(dst)])
		dst = nd
	}
	return append(dst, src...)
}

func readSecretLine(r *bufio.Reader) ([]byte, error) {
	var out []byte
	for {
		frag, err := r.ReadSlice('\n')
		out = appendSecret(out, frag)
		secret.Wipe(frag)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil && (err != io.EOF || len(out) == 0) {
			secret.Wipe(out)
			return nil, err
		}
		break
	}
	for len(out) > 0 && (out[len(out)-1] == '\n' || out[len(out)-1] == '\r') {
		out[len(out)-1] = 0
		out = out[:len(out)-1]
	}
	return out, nil
}

func readPassword(prompt string) ([]byte, error) {
	fmt.Fprint(os.Stderr, prompt)
	interactive := isTerminal(os.Stdin)

	if interactive && runtime.GOOS == "windows" {
		if pw, err := readPasswordWindows(); err == nil {
			fmt.Fprintln(os.Stderr)
			return pw, nil
		}

		fmt.Fprint(os.Stderr, "(warning: input will be visible) ")
	}

	var restore func()
	if interactive && runtime.GOOS != "windows" {
		r, err := disableEcho()
		if err != nil {
			fmt.Fprint(os.Stderr, "(warning: input will be visible) ")
		} else {
			restore = r
		}
	}

	if restore != nil {
		sig := make(chan os.Signal, 1)
		done := make(chan struct{})
		signal.Notify(sig, os.Interrupt)
		go func() {
			select {
			case <-sig:
				restore()
				fmt.Fprintln(os.Stderr)
				os.Exit(130)
			case <-done:
			}
		}()
		defer close(done)
		defer signal.Stop(sig)
		defer restore()
	}

	pw, err := readSecretLine(Stdin)
	if interactive {
		fmt.Fprintln(os.Stderr)
	}
	if err != nil {
		return nil, errors.New("could not read password")
	}
	return pw, nil
}

func AskPassword(confirm bool) ([]byte, error) {
	pw, err := readPassword("Password: ")
	if err != nil {
		return nil, err
	}
	if len(pw) == 0 {
		return nil, errors.New("password must not be empty")
	}
	if confirm {
		pw2, err := readPassword("Confirm password: ")
		if err != nil {
			secret.Wipe(pw)
			return nil, err
		}
		same := subtle.ConstantTimeCompare(pw, pw2) == 1
		secret.Wipe(pw2)
		if !same {
			secret.Wipe(pw)
			return nil, errors.New("passwords do not match")
		}
	}
	return pw, nil
}
