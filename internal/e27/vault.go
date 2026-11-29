package e27

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"

	"github.com/Kitsunesan13/zif/internal/secret"
)

type EncWriter struct {
	out io.Writer // real destination; receives the SHA-256 trailer on Close
	w   io.Writer // destination plus the running SHA-256 of everything written
	sum hash.Hash
	eng *enigma
	K   pstate
	ctr uint64
	buf []byte
}

func NewEncWriter(w io.Writer, password []byte, key *KeyConfig) (*EncWriter, error) {
	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	eng := key.engine()
	K := eng.deriveKey(password, salt, kdfMemLog)
	header := append([]byte(magic), kdfMemLog)
	header = append(header, salt...)
	header = append(header, key.keyID()...)
	sum := sha256.New()
	mw := io.MultiWriter(w, sum)
	if _, err := mw.Write(header); err != nil {
		return nil, err
	}
	return &EncWriter{out: w, w: mw, sum: sum, eng: eng, K: K, buf: make([]byte, 0, chunkSize*2)}, nil
}

func (e *EncWriter) Write(p []byte) (int, error) {
	e.buf = append(e.buf, p...)
	for len(e.buf) > chunkSize {
		if err := e.seal(e.buf[:chunkSize], 0); err != nil {
			return 0, err
		}
		e.buf = e.buf[:copy(e.buf, e.buf[chunkSize:])]
	}
	return len(p), nil
}

func (e *EncWriter) Close() error {
	err := e.seal(e.buf, 1)
	e.K = pstate{}
	if err != nil {
		return err
	}
	// Trailer: SHA-256 of the header and every record written above.
	_, err = e.out.Write(e.sum.Sum(nil))
	return err
}

func (e *EncWriter) seal(plain []byte, final byte) error {
	tag := e.eng.seal(&e.K, e.ctr, final, plain)
	e.ctr++
	var hdr [5]byte
	hdr[0] = final
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(plain)))
	if _, err := e.w.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := e.w.Write(plain); err != nil {
		return err
	}
	_, err := e.w.Write(tag[:])
	return err
}

type VaultReader struct {
	f      *os.File
	eng    *enigma
	K      pstate
	base   int64
	chunks int
	last   int
	size   int64
	cached int
	cur    int
	plain  []byte
	ct     []byte
}

const recordOverhead = 5 + tagLen

func OpenVault(path string, password []byte, key *KeyConfig) (*VaultReader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	var nv *VaultReader
	ok := false
	defer func() {
		if ok {
			return
		}
		if nv != nil {
			nv.Close()
		} else {
			f.Close()
		}
	}()

	head := make([]byte, headerLen)
	if _, err := io.ReadFull(f, head); err != nil {
		return nil, errors.New("file too short, not a zif vault")
	}
	if string(head[:len(magic)]) != magic {
		if string(head[:3]) == "E27" && head[3] >= 1 && head[3] <= 3 {
			return nil, fmt.Errorf("vault was made by an older zif version (format E27 v%d); open it with that version", head[3])
		}
		return nil, errors.New("not a zif vault (unknown format)")
	}
	memLog := head[len(magic)]
	if memLog < kdfMinLog || memLog > kdfMaxLog {
		return nil, errors.New("vault header is invalid (unsupported KDF memory setting)")
	}
	salt := head[len(magic)+1 : len(magic)+1+saltLen]
	keyID := head[len(magic)+1+saltLen:]
	if err := checkSum(f, head); err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(keyID, key.keyID()) != 1 {
		return nil, errors.New("this key file does not belong to this vault (key ID mismatch)")
	}
	eng := key.engine()
	nv = &VaultReader{
		f: f, eng: eng, base: int64(len(head)), cached: -1,
		plain: make([]byte, chunkSize), ct: make([]byte, chunkSize),
	}
	nv.K = eng.deriveKey(password, salt, memLog)
	if err := nv.verify(); err != nil {
		return nil, err
	}
	ok = true
	return nv, nil
}

// checkSum verifies the SHA-256 trailer of the whole file. f must be
// positioned right after the header (head). It needs no password, so a
// damaged or incomplete vault is reported as such before any key work.
func checkSum(f *os.File, head []byte) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	body := st.Size() - sumLen
	if body < int64(len(head)) {
		return errors.New("vault is truncated")
	}
	h := sha256.New()
	h.Write(head)
	if _, err := io.CopyN(h, f, body-int64(len(head))); err != nil {
		return errors.New("vault is truncated")
	}
	var want [sumLen]byte
	if _, err := io.ReadFull(f, want[:]); err != nil {
		return errors.New("vault is truncated")
	}
	if subtle.ConstantTimeCompare(h.Sum(nil), want[:]) != 1 {
		return errors.New("vault is damaged or incomplete (SHA-256 checksum mismatch): " +
			"the file was changed, or the copy/download did not finish")
	}
	return nil
}

func (v *VaultReader) verify() error {
	if _, err := v.f.Seek(v.base, io.SeekStart); err != nil {
		return err
	}
	r := bufio.NewReaderSize(v.f, 1<<16)
	var ctr uint64
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return errors.New("vault is truncated")
		}
		final := hdr[0]
		n32 := binary.BigEndian.Uint32(hdr[1:])
		if final > 1 || n32 > chunkSize || (final == 0 && n32 != chunkSize) {
			return errors.New("vault is corrupted")
		}
		n := int(n32)
		ct := v.ct[:n]
		if _, err := io.ReadFull(r, ct); err != nil {
			return errors.New("vault is truncated")
		}
		var tag [tagLen]byte
		if _, err := io.ReadFull(r, tag[:]); err != nil {
			return errors.New("vault is truncated")
		}
		ok := v.eng.open(&v.K, ctr, final, ct, tag[:])
		secret.Wipe(ct)
		if !ok {
			return errors.New("wrong password (the vault file is intact and the key file matches), or the vault was deliberately modified")
		}
		ctr++
		if final == 1 {
			v.last = n
			break
		}
	}
	var trailer [sumLen]byte
	if _, err := io.ReadFull(r, trailer[:]); err != nil {
		return errors.New("vault is truncated")
	}
	if _, err := r.ReadByte(); err != io.EOF {
		return errors.New("unexpected data after end of vault")
	}
	v.chunks = int(ctr)
	v.size = int64(v.chunks-1)*chunkSize + int64(v.last)
	return nil
}

func (v *VaultReader) load(idx int) error {
	if idx == v.cached {
		return nil
	}
	v.cached = -1
	changed := errors.New("vault changed or became unreadable while extracting")
	off := v.base + int64(idx)*(chunkSize+recordOverhead)
	final, n := byte(0), chunkSize
	if idx == v.chunks-1 {
		final, n = 1, v.last
	}
	var hdr [5]byte
	if _, err := v.f.ReadAt(hdr[:], off); err != nil {
		return changed
	}
	if hdr[0] != final || int(binary.BigEndian.Uint32(hdr[1:])) != n {
		return changed
	}
	buf := v.plain[:n]
	if _, err := v.f.ReadAt(buf, off+5); err != nil {
		return changed
	}
	var tag [tagLen]byte
	if _, err := v.f.ReadAt(tag[:], off+5+int64(n)); err != nil {
		return changed
	}
	if !v.eng.open(&v.K, uint64(idx), final, buf, tag[:]) {
		secret.Wipe(buf)
		return changed
	}
	v.cached, v.cur = idx, n
	return nil
}

func (v *VaultReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	done := 0
	for done < len(p) {
		pos := off + int64(done)
		if pos >= v.size {
			return done, io.EOF
		}
		if err := v.load(int(pos / chunkSize)); err != nil {
			return done, err
		}
		done += copy(p[done:], v.plain[int(pos%chunkSize):v.cur])
	}
	return done, nil
}

func (v *VaultReader) Close() error {
	secret.Wipe(v.plain)
	secret.Wipe(v.ct)
	v.K = pstate{}
	return v.f.Close()
}

// Size returns the size in bytes of the decrypted archive inside the vault.
func (v *VaultReader) Size() int64 { return v.size }
