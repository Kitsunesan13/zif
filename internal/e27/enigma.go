package e27

import (
	"crypto/subtle"
	"encoding/binary"
)

type pstate [8]uint64

func (s *pstate) getByte(n int) byte { return byte(s[n>>3] >> (8 * uint(n&7))) }
func (s *pstate) xorByte(n int, b byte) {
	s[n>>3] ^= uint64(b) << (8 * uint(n&7))
}
func (s *pstate) setByte(n int, b byte) {
	sh := 8 * uint(n&7)
	s[n>>3] = s[n>>3]&^(0xff<<sh) | uint64(b)<<sh
}

type enigma struct {
	plug [tableLen]byte

	t  [numRotors][8][tableLen]uint64
	rc [numRotors][8]uint64
}

func (k *KeyConfig) newEnigma() *enigma {
	e := &enigma{}
	copy(e.plug[:], k.payload[:tableLen])
	for r := 0; r < numRotors; r++ {
		off, step := k.offset(r), k.step(r)
		s := effectiveSbox(k.rotor(r), off)
		for c := 0; c < 8; c++ {
			for x := 0; x < tableLen; x++ {
				var v uint64
				for j := 0; j < 8; j++ {
					v |= uint64(gmul(s[x], mdsRow[(j-c)&7])) << (8 * uint(j))
				}
				e.t[r][c][x] = v
			}
		}

		for i := 0; i < 8; i++ {
			var v uint64
			for j := 0; j < 8; j++ {
				v |= uint64(off+step*byte(8*i+j+1)) << (8 * uint(j))
			}
			e.rc[r][i] = v
		}
	}
	return e
}

func (e *enigma) plugLayer(s *pstate) {
	for i := 0; i < 8; i++ {
		w := s[i]
		s[i] = uint64(e.plug[byte(w)]) |
			uint64(e.plug[byte(w>>8)])<<8 |
			uint64(e.plug[byte(w>>16)])<<16 |
			uint64(e.plug[byte(w>>24)])<<24 |
			uint64(e.plug[byte(w>>32)])<<32 |
			uint64(e.plug[byte(w>>40)])<<40 |
			uint64(e.plug[byte(w>>48)])<<48 |
			uint64(e.plug[byte(w>>56)])<<56
	}
}

func (e *enigma) permute(s *pstate) {
	e.plugLayer(s)
	for r := 0; r < numRotors; r++ {
		t := &e.t[r]
		rc := &e.rc[r]
		var n pstate
		for i := 0; i < 8; i++ {
			n[i] = t[0][byte(s[i])] ^
				t[1][byte(s[(i+7)&7]>>8)] ^
				t[2][byte(s[(i+6)&7]>>16)] ^
				t[3][byte(s[(i+5)&7]>>24)] ^
				t[4][byte(s[(i+4)&7]>>32)] ^
				t[5][byte(s[(i+3)&7]>>40)] ^
				t[6][byte(s[(i+2)&7]>>48)] ^
				t[7][byte(s[(i+1)&7]>>56)] ^
				rc[i]
		}
		*s = n
	}
	e.plugLayer(s)
}

func (e *enigma) absorb(s *pstate, msg []byte) {
	for len(msg) >= rateBytes {
		for w := 0; w < 4; w++ {
			s[w] ^= binary.LittleEndian.Uint64(msg[8*w:])
		}
		e.permute(s)
		msg = msg[rateBytes:]
	}
	for j, b := range msg {
		s.xorByte(j, b)
	}
	s.xorByte(len(msg), 0x01)
	s.xorByte(rateBytes-1, 0x80)
	e.permute(s)
}

func (e *enigma) hash(label string, data []byte, n int) []byte {
	var s pstate
	msg := append([]byte(label), data...)
	e.absorb(&s, msg)
	out := make([]byte, 32)
	for w := 0; w < 4; w++ {
		binary.LittleEndian.PutUint64(out[8*w:], s[w])
	}
	return out[:n]
}

func (e *enigma) crypt(s *pstate, in, out []byte, decrypt bool) {
	n := len(in)
	i := 0
	for ; n-i >= rateBytes; i += rateBytes {
		for w := 0; w < 4; w++ {
			x := binary.LittleEndian.Uint64(in[i+8*w:])
			y := x ^ s[w]
			binary.LittleEndian.PutUint64(out[i+8*w:], y)
			if decrypt {
				s[w] = x
			} else {
				s[w] = y
			}
		}
		e.permute(s)
	}
	m := n - i
	for j := 0; j < m; j++ {
		x := in[i+j]
		y := x ^ s.getByte(j)
		out[i+j] = y
		if decrypt {
			s.setByte(j, x)
		} else {
			s.setByte(j, y)
		}
	}
	s.xorByte(m, 0x01)
	s.xorByte(rateBytes-1, 0x80)
	e.permute(s)
}

func tagOf(s *pstate) (t [tagLen]byte) {
	binary.LittleEndian.PutUint64(t[0:], s[0])
	binary.LittleEndian.PutUint64(t[8:], s[1])
	return
}

func (e *enigma) seal(K *pstate, ctr uint64, final byte, data []byte) [tagLen]byte {
	s := e.chunkState(K, ctr, final)
	e.crypt(&s, data, data, false)
	return tagOf(&s)
}

func (e *enigma) open(K *pstate, ctr uint64, final byte, data, tag []byte) bool {
	s := e.chunkState(K, ctr, final)
	e.crypt(&s, data, data, true)
	want := tagOf(&s)
	return subtle.ConstantTimeCompare(want[:], tag) == 1
}
