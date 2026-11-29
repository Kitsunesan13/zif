package e27

import (
	"encoding/binary"

	"github.com/Kitsunesan13/zif/internal/secret"
)

func (e *enigma) mix(s *pstate) {
	t := *s
	e.permute(s)
	for w := range s {
		s[w] ^= t[w]
	}
}

func (e *enigma) deriveKey(password, salt []byte, memLog uint8) pstate {
	blocks := 1 << memLog
	msg := make([]byte, 0, 32+len(salt)+len(password))
	msg = append(msg, "E27-KDF/2\x00"...)
	msg = append(msg, salt...)
	msg = append(msg, memLog)
	msg = binary.BigEndian.AppendUint32(msg, uint32(len(password)))
	msg = append(msg, password...)
	var s pstate
	e.absorb(&s, msg)
	secret.Wipe(msg)

	v := make([]pstate, blocks)
	for i := range v {
		v[i] = s
		e.mix(&s)
	}
	for i := 0; i < blocks; i++ {
		j := int(s[0] & uint64(blocks-1))
		for w := range s {
			s[w] ^= v[j][w]
		}
		e.mix(&s)
	}
	for i := range v {
		v[i] = pstate{}
	}
	return s
}

func (e *enigma) chunkState(K *pstate, ctr uint64, final byte) pstate {
	s := *K
	s[4] ^= ctr
	s[5] ^= uint64(final) | 0x100
	e.permute(&s)
	return s
}
