package world

import "testing"

const testVisitor = "00112233445566ff"

func TestCredentialRoundTrip(t *testing.T) {
	w := New(testSeed, "")
	for _, k := range []CredKind{CredPortal, CredAPI, CredDatabase, CredSession} {
		c := w.Issue(testVisitor, k)
		if len(c) != 26 {
			t.Errorf("credential %q has %d characters, want 26", c, len(c))
		}
		for _, text := range []string{"x=" + c + "&y", c, "Bearer " + c, "prefix" + c + "suffix"} {
			id, kind, ok := w.Find(text)
			if id != testVisitor || kind != k || !ok {
				t.Errorf("Find(%q) = %q, %v, %v", text, id, kind, ok)
			}
		}
	}
	if w.Issue(testVisitor, CredAPI) == w.Issue(testVisitor, CredPortal) {
		t.Error("two kinds share one credential")
	}
}

func TestForgedCredential(t *testing.T) {
	w := New(testSeed, "")
	c := w.Issue(testVisitor, CredAPI)
	for i := range 25 {
		b := []byte(c)
		if b[i] == 'a' {
			b[i] = 'b'
		} else {
			b[i] = 'a'
		}
		if _, _, ok := w.Find(string(b)); ok {
			t.Errorf("accepted a credential changed at position %d", i)
		}
	}
	if _, _, ok := New("another", "").Find(c); ok {
		t.Error("accepted a credential from another seed")
	}
	if _, _, ok := w.Find(""); ok {
		t.Error("accepted empty text")
	}
}
