package world

import (
	"encoding/base32"
	"encoding/hex"
)

// CredKind says what a fake credential pretends to open. Zero means none.
type CredKind byte

const (
	CredPortal CredKind = iota + 1
	CredAPI
	CredDatabase
	CredSession
)

const credLen = 26

var credEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// Issue returns a credential that looks random but hides who it was shown to:
// the encrypted block visitor (8 bytes) | kind (1) | zeros (7).
func (w *World) Issue(visitorID string, k CredKind) string {
	var b [16]byte
	if id, err := hex.DecodeString(visitorID); err == nil {
		copy(b[:8], id)
	}
	b[8] = byte(k)
	w.block.Encrypt(b[:], b[:])
	return credEncoding.EncodeToString(b[:])
}

// Find looks for a credential issued by this world anywhere in the text.
func (w *World) Find(text string) (visitorID string, k CredKind, ok bool) {
	run := 0
	for i := range len(text) {
		c := text[i]
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			run = 0
			continue
		}
		if run++; run < credLen {
			continue
		}
		var b [16]byte
		if n, err := credEncoding.Decode(b[:], []byte(text[i+1-credLen:i+1])); err != nil || n != 16 {
			continue
		}
		w.block.Decrypt(b[:], b[:])
		kind := CredKind(b[8])
		if [7]byte(b[9:]) == [7]byte{} && kind >= CredPortal && kind <= CredSession {
			return hex.EncodeToString(b[:8]), kind, true
		}
	}
	return "", 0, false
}
