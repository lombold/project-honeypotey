// Package world computes a fake company from a secret seed. Nothing is stored:
// the same seed, visitor and path always give the same answer.
package world

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/rand/v2"
	"net/netip"
	"strings"
	"time"
)

// Invented names. On 2026-12-17 none of their first words had a match in the
// Swiss company register (zefix.ch), and a web search found no such company.
var companyNames = []string{
	"Quarzbach Logistik AG",
	"Grattalp Logistik AG",
	"Nebelgrat Logistik AG",
	"Firnbach Logistik AG",
	"Zwirnbach Logistik AG",
	"Kelchalp Logistik AG",
}

type World struct {
	Company string
	slug    string
	domain  string // unique name below the reserved .internal domain
	key     []byte
	block   cipher.Block
	epoch   time.Time // dates in content count back from here
}

func New(seed, companyName string) *World {
	key := sha256.Sum256([]byte("honeypotey\x00" + seed))
	now := time.Now().UTC()
	w := &World{Company: companyName, key: key[:], epoch: time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)}
	block, err := aes.NewCipher(w.MAC("credentials")[:16])
	if err != nil {
		panic(err) // only possible with a wrong key length
	}
	w.block = block
	if w.Company == "" {
		w.Company = companyNames[w.Rand("company").IntN(len(companyNames))]
	}
	w.slug = slugify(w.Company)
	w.domain = w.slug + "-" + hex.EncodeToString(w.MAC("domain")[:2]) + ".internal"
	return w
}

// MAC returns 32 bytes that only the holder of the seed can compute.
func (w *World) MAC(parts ...string) []byte {
	m := hmac.New(sha256.New, w.key)
	for _, p := range parts {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(p)))
		m.Write(n[:])
		m.Write([]byte(p))
	}
	return m.Sum(nil)
}

// Rand returns a generator whose sequence depends only on the seed and parts.
func (w *World) Rand(parts ...string) *rand.Rand {
	return rand.New(rand.NewChaCha8([32]byte(w.MAC(append([]string{"rand"}, parts...)...))))
}

// VisitorID names a client address. It stays the same across restarts.
func (w *World) VisitorID(p netip.Prefix) string {
	return hex.EncodeToString(w.MAC("visitor", p.String())[:8])
}

func (w *World) host(name string) string { return name + "." + w.domain }

func slugify(name string) string {
	s := strings.NewReplacer("ä", "ae", "ö", "oe", "ü", "ue").Replace(strings.ToLower(name))
	words := strings.FieldsFunc(s, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') })
	var keep []string
	for _, word := range words {
		switch word {
		case "ag", "gmbh", "sa", "logistik":
		default:
			keep = append(keep, word)
		}
	}
	if len(keep) == 0 {
		return "corp"
	}
	s = strings.Join(keep, "-")
	return strings.Trim(s[:min(len(s), 40)], "-")
}
