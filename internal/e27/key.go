package e27

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

type KeyConfig struct {
	payload []byte
	eng     *enigma
}

func newKeyConfig(payload []byte) *KeyConfig { return &KeyConfig{payload: payload} }

func (k *KeyConfig) rotor(r int) []byte { return k.payload[(r+1)*tableLen : (r+2)*tableLen] }
func (k *KeyConfig) offset(r int) byte  { return k.payload[(numRotors+1)*tableLen+r] }
func (k *KeyConfig) step(r int) byte    { return k.payload[(numRotors+1)*tableLen+numRotors+r] }

func (k *KeyConfig) engine() *enigma {
	if k.eng == nil {
		k.eng = k.newEnigma()
	}
	return k.eng
}

func randBelow(n int) (int, error) {
	limit := 256 - 256%n
	var b [1]byte
	for {
		if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
			return 0, err
		}
		if int(b[0]) < limit {
			return int(b[0]) % n, nil
		}
	}
}

func randomPerm(p []byte) error {
	for i := range p {
		p[i] = byte(i)
	}
	for j := tableLen - 1; j >= 1; j-- {
		k, err := randBelow(j + 1)
		if err != nil {
			return err
		}
		p[j], p[k] = p[k], p[j]
	}
	return nil
}

func GenerateKey() (*KeyConfig, error) {
	payload := make([]byte, keyPayloadLen)
	if err := randomPerm(payload[:tableLen]); err != nil {
		return nil, err
	}
	k := newKeyConfig(payload)
	base := (numRotors + 1) * tableLen
	for r := 0; r < numRotors; r++ {
		rot := k.rotor(r)
		for {
			if err := randomPerm(rot); err != nil {
				return nil, err
			}
			o, err := randBelow(256)
			if err != nil {
				return nil, err
			}
			payload[base+r] = byte(o)
			s := effectiveSbox(rot, byte(o))
			if goodSbox(&s) {
				break
			}
		}
		s, err := randBelow(128)
		if err != nil {
			return nil, err
		}
		payload[base+numRotors+r] = byte(s*2 + 1)
	}
	return k, nil
}

func (k *KeyConfig) keyID() []byte {
	return k.engine().hash("E27-key-checksum", k.payload, keyIDLen)
}

// ID returns the short hex key ID. It is the "Checksum:" line of the key file
// and is also stored in the header of every vault made with this key, so a
// wrong key file can be recognised before any password work is done.
func (k *KeyConfig) ID() string { return hex.EncodeToString(k.keyID()) }

func (k *KeyConfig) checksum() string { return k.ID() }

func (k *KeyConfig) Text() string {
	var sb strings.Builder
	sb.WriteString(keyBegin + "\n")
	sb.WriteString("Version: " + keyVersion + "\n")
	enc := base64.StdEncoding.EncodeToString(k.payload)
	for len(enc) > 0 {
		n := 64
		if len(enc) < n {
			n = len(enc)
		}
		sb.WriteString(enc[:n] + "\n")
		enc = enc[n:]
	}
	sb.WriteString("Checksum: " + k.checksum() + "\n")
	sb.WriteString(KeyEnd + "\n")
	return sb.String()
}

func isPermutation(p []byte) bool {
	var seen [256]bool
	for _, v := range p {
		if seen[v] {
			return false
		}
		seen[v] = true
	}
	return len(p) == 256
}

func ParseKey(text string) (*KeyConfig, error) {
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	in, ended := false, false
	var b64 strings.Builder
	checksum := ""
loop:
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "":
		case line == keyBegin:
			in = true
		case !in:
		case line == KeyEnd:
			ended = true
			break loop
		case strings.HasPrefix(line, "Version:"):
			if strings.TrimSpace(strings.TrimPrefix(line, "Version:")) != keyVersion {
				return nil, errors.New("unsupported key version")
			}
		case strings.HasPrefix(line, "Checksum:"):
			checksum = strings.TrimSpace(strings.TrimPrefix(line, "Checksum:"))
		default:
			b64.WriteString(strings.Join(strings.Fields(line), ""))
		}
	}
	if !in {
		return nil, errors.New("key block not found (missing BEGIN line)")
	}
	if !ended {
		return nil, errors.New("key block incomplete (missing END line)")
	}
	payload, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil {
		return nil, errors.New("key is corrupted (bad base64, check the copy/paste)")
	}
	if len(payload) != keyPayloadLen {
		return nil, errors.New("key is corrupted (wrong length, check the copy/paste)")
	}
	k := newKeyConfig(payload)
	if checksum == "" || !strings.EqualFold(checksum, k.checksum()) {
		return nil, errors.New("key is corrupted (checksum mismatch, check the copy/paste)")
	}
	for t := 0; t <= numRotors; t++ {
		if !isPermutation(payload[t*tableLen : (t+1)*tableLen]) {
			return nil, errors.New("key is invalid (table is not a permutation)")
		}
	}
	for r := 0; r < numRotors; r++ {
		if k.step(r)%2 == 0 {
			return nil, errors.New("key is invalid (even step value)")
		}
		s := effectiveSbox(k.rotor(r), k.offset(r))
		if !goodSbox(&s) {
			return nil, errors.New("key is invalid (weak rotor)")
		}
	}
	return k, nil
}

func LoadKeyFile(path string) (*KeyConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read key file: %v", err)
	}
	k, err := ParseKey(string(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	return k, nil
}
