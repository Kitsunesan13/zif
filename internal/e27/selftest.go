package e27

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/kitsunesan13/zif/internal/archive"
)

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		panic(err)
	}
	return b
}

func hamming(a, b *pstate) int {
	d := 0
	for i := range a {
		d += bits.OnesCount64(a[i] ^ b[i])
	}
	return d
}

func SelfTest() error {
	fails := 0
	rep := func(pass bool, name, detail string) {
		st := "PASS"
		if !pass {
			st = "FAIL"
			fails++
		}
		fmt.Printf("  [%s] %s\n         %s\n", st, name, detail)
	}
	fmt.Println("E27 self-test (ZIF pure-Enigma cipher, 27 rotors)")
	fmt.Println("(sanity checks only; passing them is NOT a proof of security)")
	fmt.Println()

	ok, n := checkMDS()
	rep(ok, "diffusion matrix is MDS", fmt.Sprintf("%d square submatrices, all invertible (branch number 9)", n))

	t0 := time.Now()
	key, err := GenerateKey()
	if err != nil {
		return err
	}
	gen := time.Since(t0)
	worstDU, worstNL := 0, 999
	for r := 0; r < numRotors; r++ {
		s := effectiveSbox(key.rotor(r), key.offset(r))
		du, nl := sboxQuality(&s)
		if du > worstDU {
			worstDU = du
		}
		if nl < worstNL {
			worstNL = nl
		}
	}
	rep(worstDU <= sboxMaxDU && worstNL >= sboxMinNL, "rotor quality",
		fmt.Sprintf("%d rotors; worst differential uniformity %d, worst nonlinearity %d (AES: 4 / 112); key generated in %v",
			numRotors, worstDU, worstNL, gen.Round(time.Millisecond)))

	k2, perr := ParseKey(key.Text())
	same := perr == nil && bytes.Equal(k2.payload, key.payload)
	bad := strings.Replace(key.Text(), "\n", "\nA", 3)
	_, berr := ParseKey(bad)
	rep(same && berr != nil, "key file round-trip and typo detection",
		fmt.Sprintf("valid key parses back identical: %v; damaged key rejected: %v", same, berr != nil))

	eng := key.engine()

	const trials = 4000
	sum, minD, maxD := 0, 512, 0
	for i := 0; i < trials; i++ {
		var a pstate
		raw := randBytes(66)
		for j := 0; j < 64; j++ {
			a.setByte(j, raw[j])
		}
		b := a
		bit := (int(raw[64])<<8 | int(raw[65])) % 512
		b[bit>>6] ^= 1 << uint(bit&63)
		eng.permute(&a)
		eng.permute(&b)
		d := hamming(&a, &b)
		sum += d
		if d < minD {
			minD = d
		}
		if d > maxD {
			maxD = d
		}
	}
	mean := float64(sum) / trials
	rep(mean > 254 && mean < 258 && minD > 188 && maxD < 324, "avalanche of the permutation",
		fmt.Sprintf("flip 1 of 512 input bits -> %.1f of 512 output bits change on average (ideal 256), min %d, max %d, %d trials", mean, minD, maxD, trials))

	groups := numRotors / 4
	active := groups * 81
	rep(true, "design bound (heuristic estimate, not a proof)",
		fmt.Sprintf("branch number 9 => >= 81 active rotors per 4 rounds => >= %d over %d rounds; "+
			"each active rotor passes a differential with prob <= %d/256, so if rounds behave independently one differential trail has prob <= 2^-%d "+
			"(differential only: linear, integral and algebraic attacks are not covered, and generic attacks on the 512-bit state are far cheaper than this bound)",
			active, numRotors, sboxMaxDU, int(float64(active)*math.Log2(256.0/float64(sboxMaxDU)))))

	salt := randBytes(saltLen)
	t0 = time.Now()
	ka := eng.deriveKey([]byte("correct horse battery staple"), salt, kdfMemLog)
	kdfTime := time.Since(t0)
	kb := eng.deriveKey([]byte("correct horse battery stapld"), salt, kdfMemLog)
	salt2 := append([]byte(nil), salt...)
	salt2[0] ^= 1
	kc := eng.deriveKey([]byte("correct horse battery staple"), salt2, kdfMemLog)
	kd := eng.deriveKey([]byte("correct horse battery staple"), salt, kdfMemLog-1)
	dpw, dsalt, dmem := hamming(&ka, &kb), hamming(&ka, &kc), hamming(&ka, &kd)
	rep(dpw > 200 && dpw < 312 && dsalt > 200 && dsalt < 312 && dmem > 200 && dmem < 312, "key derivation sensitivity",
		fmt.Sprintf("1 password character -> %d/512 state bits differ; 1 salt bit -> %d/512; 1 memory-setting step -> %d/512 (ideal 256); memory-hard: %d MiB, %d permutation calls = %v per guess",
			dpw, dsalt, dmem, kdfBlocks*64>>20, 2*kdfBlocks, kdfTime.Round(time.Millisecond)))

	const total = 4 << 20
	data := make([]byte, total)
	for off, ctr := 0, uint64(0); off < total; off, ctr = off+chunkSize, ctr+1 {
		eng.seal(&ka, ctr, 0, data[off:off+chunkSize])
	}
	var freq [256]int
	ones := 0
	for _, b := range data {
		freq[b]++
		ones += bits.OnesCount8(b)
	}
	frac := float64(ones) / float64(total*8)
	chi := 0.0
	exp := float64(total) / 256
	for _, f := range freq {
		d := float64(f) - exp
		chi += d * d / exp
	}
	rep(frac > 0.4995 && frac < 0.5005 && chi > 180 && chi < 340, "keystream statistics",
		fmt.Sprintf("4 MiB of encrypted zeros: %.5f of bits are 1 (ideal 0.5), byte chi-square %.1f (255 dof, expect ~255 +-23)", frac, chi))

	msg := randBytes(100000)
	ref := append([]byte(nil), msg...)
	buf := append([]byte(nil), msg...)
	tag := eng.seal(&ka, 7, 1, buf)
	differs := !bytes.Equal(buf, ref)
	good := append([]byte(nil), buf...)
	roundTrip := eng.open(&ka, 7, 1, good, tag[:]) && bytes.Equal(good, ref)
	flip := func(mut func(ct []byte, tg []byte), ctr uint64, final byte, K *pstate) bool {
		ct := append([]byte(nil), buf...)
		tg := append([]byte(nil), tag[:]...)
		mut(ct, tg)
		return !eng.open(K, ctr, final, ct, tg)
	}
	noop := func(ct, tg []byte) {}
	rej := flip(func(ct, tg []byte) { ct[50000] ^= 1 }, 7, 1, &ka) &&
		flip(func(ct, tg []byte) { tg[3] ^= 0x10 }, 7, 1, &ka) &&
		flip(noop, 8, 1, &ka) &&
		flip(noop, 7, 0, &ka) &&
		flip(noop, 7, 1, &kb)
	short := append([]byte(nil), buf[:len(buf)-1]...)
	trunc := !eng.open(&ka, 7, 1, short, tag[:])
	rep(differs && roundTrip && rej && trunc, "authenticated encryption",
		fmt.Sprintf("round-trip ok: %v; rejected: flipped ciphertext bit, flipped tag bit, wrong chunk number, wrong final flag, wrong password, truncation: %v",
			roundTrip, rej && trunc))

	vok, vdetail := vaultSelfTest(key)
	rep(vok, "vault round-trip, streaming read and extraction safety", vdetail)

	speed := make([]byte, 16<<20)
	t0 = time.Now()
	for off, ctr := 0, uint64(0); off < len(speed); off, ctr = off+chunkSize, ctr+1 {
		eng.seal(&ka, ctr, 0, speed[off:off+chunkSize])
	}
	el := time.Since(t0).Seconds()
	fmt.Printf("\n  speed: %.1f MB/s encrypt+authenticate (single thread)\n", 16/el)

	fmt.Println()
	if fails > 0 {
		return fmt.Errorf("%d self-test check(s) failed", fails)
	}
	fmt.Println("All self-test checks passed.")
	return nil
}

func vaultSelfTest(key *KeyConfig) (bool, string) {
	fail := func(f string, a ...any) (bool, string) { return false, fmt.Sprintf(f, a...) }
	tmp, err := os.MkdirTemp("", "zif-selftest-*")
	if err != nil {
		return fail("%v", err)
	}
	defer os.RemoveAll(tmp)

	src := filepath.Join(tmp, "src")
	files := map[string][]byte{
		"a.txt":          []byte("hello zif"),
		"empty.bin":      {},
		"sub/big.bin":    randBytes(3*chunkSize + 1234),
		"sub/deep/b.txt": randBytes(5000),
	}
	for name, data := range files {
		p := filepath.Join(src, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			return fail("%v", err)
		}
		if err := os.WriteFile(p, data, 0644); err != nil {
			return fail("%v", err)
		}
	}

	pw := []byte("self-test password")
	vault := filepath.Join(tmp, "t.zif")
	f, err := os.Create(vault)
	if err != nil {
		return fail("%v", err)
	}
	enc, err := NewEncWriter(f, pw, key)
	if err != nil {
		return fail("%v", err)
	}
	if err := archive.Zip(src, enc); err != nil {
		return fail("zip: %v", err)
	}
	if err := enc.Close(); err != nil {
		return fail("%v", err)
	}
	f.Close()
	raw, err := os.ReadFile(vault)
	if err != nil {
		return fail("%v", err)
	}

	v, err := OpenVault(vault, pw, key)
	if err != nil {
		return fail("open: %v", err)
	}
	defer v.Close()
	out1 := filepath.Join(tmp, "out1")
	if err := archive.Unzip(v, v.size, out1); err != nil {
		return fail("extract: %v", err)
	}
	same := true
	for name, data := range files {
		got, err := os.ReadFile(filepath.Join(out1, "src", filepath.FromSlash(name)))
		if err != nil || !bytes.Equal(got, data) {
			same = false
		}
	}

	again := archive.Unzip(v, v.size, out1)
	got, _ := os.ReadFile(filepath.Join(out1, "src", "a.txt"))
	noOverwrite := again != nil && bytes.Equal(got, files["a.txt"])

	noSymlink := true
	if runtime.GOOS != "windows" {
		out2, outside := filepath.Join(tmp, "out2"), filepath.Join(tmp, "outside")
		os.MkdirAll(out2, 0755)
		os.MkdirAll(outside, 0755)
		if err := os.Symlink(outside, filepath.Join(out2, "src")); err == nil {
			e := archive.Unzip(v, v.size, out2)
			left, _ := os.ReadDir(outside)
			noSymlink = e != nil && len(left) == 0
		}
	}

	_, wrongPw := OpenVault(vault, []byte("wrong password"), key)
	bad := append([]byte(nil), raw...)
	bad[len(bad)/2] ^= 1
	badPath := filepath.Join(tmp, "bad.zif")
	os.WriteFile(badPath, bad, 0644)
	_, tampered := OpenVault(badPath, pw, key)
	shortPath := filepath.Join(tmp, "short.zif")
	os.WriteFile(shortPath, raw[:len(raw)-20], 0644)
	_, truncated := OpenVault(shortPath, pw, key)

	hdrBad := append([]byte(nil), raw...)
	hdrBad[len(magic)] ^= 1
	hdrBadPath := filepath.Join(tmp, "hdrbad.zif")
	os.WriteFile(hdrBadPath, hdrBad, 0644)
	_, hdrTampered := OpenVault(hdrBadPath, pw, key)
	hdrBad[len(magic)] = 0xff
	os.WriteFile(hdrBadPath, hdrBad, 0644)
	_, hdrRange := OpenVault(hdrBadPath, pw, key)

	// damage is reported as damage (SHA-256 trailer), not as "wrong password"
	damageMsg := tampered != nil && strings.Contains(tampered.Error(), "checksum") &&
		truncated != nil && strings.Contains(truncated.Error(), "checksum")

	// tampering with a recomputed trailer must still be caught by the cipher itself
	fixed := append([]byte(nil), raw...)
	fixed[len(fixed)/2] ^= 1
	fixedSum := sha256.Sum256(fixed[:len(fixed)-sumLen])
	copy(fixed[len(fixed)-sumLen:], fixedSum[:])
	fixedPath := filepath.Join(tmp, "fixed.zif")
	os.WriteFile(fixedPath, fixed, 0644)
	_, tagCheck := OpenVault(fixedPath, pw, key)
	tagMsg := tagCheck != nil && strings.Contains(tagCheck.Error(), "wrong password")

	// a vault opened with another vault's key file is recognised by its key ID
	otherKey, kerr := GenerateKey()
	if kerr != nil {
		return fail("%v", kerr)
	}
	_, wrongKey := OpenVault(vault, pw, otherKey)
	keyMsg := wrongKey != nil && strings.Contains(wrongKey.Error(), "key ID")

	ok := same && noOverwrite && noSymlink && wrongPw != nil && tampered != nil && truncated != nil &&
		hdrTampered != nil && hdrRange != nil && damageMsg && tagMsg && keyMsg
	return ok, fmt.Sprintf("%d chunks, files identical: %v; refused: wrong password, flipped byte, truncation: %v; "+
		"altered or out-of-range KDF setting in header refused: %v; "+
		"damage reported via SHA-256 trailer: %v; tampering with recomputed trailer caught by cipher: %v; "+
		"wrong key file detected by key ID: %v; "+
		"existing file not overwritten: %v; symlink not followed: %v; RAM use: 2 x %d KiB buffers",
		v.chunks, same, wrongPw != nil && tampered != nil && truncated != nil, hdrTampered != nil && hdrRange != nil,
		damageMsg, tagMsg, keyMsg, noOverwrite, noSymlink, chunkSize/1024)
}
