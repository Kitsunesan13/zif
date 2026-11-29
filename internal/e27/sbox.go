package e27

import (
	"math/bits"
)

var mdsRow = [8]byte{1, 1, 4, 1, 8, 5, 2, 9}

func gmul(a, b byte) byte {
	var p byte
	for b != 0 {
		if b&1 != 0 {
			p ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= 0x1d
		}
		b >>= 1
	}
	return p
}

func sboxQuality(s *[tableLen]byte) (du, nl int) {
	for dx := 1; dx < tableLen; dx++ {
		var cnt [tableLen]int
		for x := 0; x < tableLen; x++ {
			cnt[s[x]^s[x^dx]]++
		}
		for _, c := range cnt {
			if c > du {
				du = c
			}
		}
	}
	maxW := 0
	var w [tableLen]int
	for b := 1; b < tableLen; b++ {
		for x := 0; x < tableLen; x++ {
			if bits.OnesCount8(s[x]&byte(b))&1 == 1 {
				w[x] = -1
			} else {
				w[x] = 1
			}
		}
		for h := 1; h < tableLen; h <<= 1 {
			for i := 0; i < tableLen; i += h << 1 {
				for j := i; j < i+h; j++ {
					a, c := w[j], w[j+h]
					w[j], w[j+h] = a+c, a-c
				}
			}
		}
		for _, v := range w {
			if v < 0 {
				v = -v
			}
			if v > maxW {
				maxW = v
			}
		}
	}
	return du, 128 - maxW/2
}

func effectiveSbox(rot []byte, offset byte) [tableLen]byte {
	var t [tableLen]byte
	for x := 0; x < tableLen; x++ {
		t[x] = rot[byte(x)+offset] - offset
	}
	return t
}

func goodSbox(s *[tableLen]byte) bool {
	du, nl := sboxQuality(s)
	return du <= sboxMaxDU && nl >= sboxMinNL
}

func gfInverseTable() (inv [256]byte) {
	for a := 1; a < 256; a++ {
		for b := 1; b < 256; b++ {
			if gmul(byte(a), byte(b)) == 1 {
				inv[a] = byte(b)
				break
			}
		}
	}
	return
}

func checkMDS() (ok bool, count int) {
	inv := gfInverseTable()
	var C [8][8]byte
	for k := 0; k < 8; k++ {
		for j := 0; j < 8; j++ {
			C[k][j] = mdsRow[(j-k)&7]
		}
	}
	nonSingular := func(m [][]byte) bool {
		n := len(m)
		for c := 0; c < n; c++ {
			p := -1
			for r := c; r < n; r++ {
				if m[r][c] != 0 {
					p = r
					break
				}
			}
			if p < 0 {
				return false
			}
			m[c], m[p] = m[p], m[c]
			iv := inv[m[c][c]]
			for r := c + 1; r < n; r++ {
				if m[r][c] == 0 {
					continue
				}
				f := gmul(m[r][c], iv)
				for k := c; k < n; k++ {
					m[r][k] ^= gmul(f, m[c][k])
				}
			}
		}
		return true
	}
	for rm := 1; rm < 256; rm++ {
		for cm := 1; cm < 256; cm++ {
			if bits.OnesCount(uint(rm)) != bits.OnesCount(uint(cm)) {
				continue
			}
			var rows, cols []int
			for i := 0; i < 8; i++ {
				if rm>>uint(i)&1 == 1 {
					rows = append(rows, i)
				}
				if cm>>uint(i)&1 == 1 {
					cols = append(cols, i)
				}
			}
			m := make([][]byte, len(rows))
			for a, ri := range rows {
				m[a] = make([]byte, len(cols))
				for b, ci := range cols {
					m[a][b] = C[ri][ci]
				}
			}
			count++
			if !nonSingular(m) {
				return false, count
			}
		}
	}
	return true, count
}
