// Package e27 implements the E27 Enigma-style sponge cipher, the key file
// format, the memory-hard password KDF and the streaming .zif vault format.
//
// E27 is an educational design and has not been independently audited.
package e27

const (
	magic     = "E27\x04"
	saltLen   = 16
	chunkSize = 64 * 1024
	tagLen    = 16

	kdfMemLog = 19
	kdfBlocks = 1 << kdfMemLog
	kdfMinLog = 14
	kdfMaxLog = 24

	keyIDLen = 4  // bytes of key ID stored in the vault header
	sumLen   = 32 // bytes of SHA-256 trailer at the end of the vault

	headerLen = len(magic) + 1 + saltLen + keyIDLen

	VaultExt   = ".zif"
	KeyExt     = ".zifkey.txt"
	keyBegin   = "-----BEGIN ZIF KEY-----"
	KeyEnd     = "-----END ZIF KEY-----"
	keyVersion = "3"

	numRotors     = 27
	tableLen      = 256
	keyPayloadLen = (numRotors+1)*tableLen + 2*numRotors

	rateBytes = 32

	sboxMaxDU = 10
	sboxMinNL = 94
)
