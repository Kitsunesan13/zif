// Package secret holds small helpers for handling sensitive bytes in memory.
package secret

// Wipe overwrites b with zeros so secrets do not linger in memory.
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
