package event

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const maxBody = 4096

const secretWords = `pass|pwd|secret|token|api[-_]?key|credential|authorization|cookie|session|\bpin\b|\botp\b`

var (
	secretName = regexp.MustCompile(`(?i)` + secretWords)
	// name = value, "name": "value" and <name>value in text of unknown format
	looseValue = regexp.MustCompile(`(?i)([\w-]*(?:` + secretWords + `)[\w-]*["']?\s*[:=>]\s*["']?)([^&"'<\s]+)`)
	// the part of a multipart form whose name sounds secret
	multipartValue = regexp.MustCompile(`(?is)(name="[^"]*(?:` + secretWords + `)[^"]*".*?\r?\n\r?\n)(.*?)(\r?\n--|$)`)
)

// Redactor masks values that may be real stolen secrets. Equal secrets get
// equal masks, so reuse stays visible.
type Redactor struct{ key []byte }

func NewRedactor(seed string) *Redactor {
	k := sha256.Sum256([]byte("honeypotey log masking\x00" + seed))
	return &Redactor{key: k[:]}
}

func (r *Redactor) Secret(s string) string {
	m := hmac.New(sha256.New, r.key)
	m.Write([]byte(s))
	return fmt.Sprintf("hmac:%s,len:%d", hex.EncodeToString(m.Sum(nil)[:6]), len(s))
}

func (r *Redactor) Header(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for name, values := range h {
		v := strings.Join(values, ", ")
		if secretName.MatchString(name) {
			v = r.Secret(v)
		} else {
			v = r.loose(v)
		}
		out[name] = v[:min(len(v), maxBody)]
	}
	return out
}

func (r *Redactor) Query(q string) string { return r.pairs(q) }

func (r *Redactor) Body(contentType string, b []byte) string {
	var out string
	var v any
	switch {
	case json.Unmarshal(b, &v) == nil:
		out = r.json(v)
	case bytes.Contains(b, []byte(`name="`)):
		out = r.loose(multipartValue.ReplaceAllStringFunc(string(b), func(s string) string {
			m := multipartValue.FindStringSubmatch(s)
			return m[1] + r.Secret(m[2]) + m[3]
		}))
	default:
		out = r.pairs(string(b))
	}
	return out[:min(len(out), maxBody)]
}

func (r *Redactor) json(v any) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(r.mask(v, false))
	return strings.TrimSuffix(b.String(), "\n")
}

func (r *Redactor) mask(v any, secret bool) any {
	switch v := v.(type) {
	case map[string]any:
		for k := range v {
			v[k] = r.mask(v[k], secret || secretName.MatchString(k))
		}
	case []any:
		for i := range v {
			v[i] = r.mask(v[i], secret)
		}
	case string:
		if secret {
			return r.Secret(v)
		}
		return r.loose(v)
	case float64:
		if secret {
			return r.Secret(fmt.Sprint(v))
		}
	}
	return v
}

// pairs masks a=b&c=d text by name.
func (r *Redactor) pairs(s string) string {
	parts := strings.Split(s, "&")
	for i, p := range parts {
		name, value, ok := strings.Cut(p, "=")
		if d, err := url.QueryUnescape(name); err == nil {
			name = d
		}
		if ok && secretName.MatchString(name) {
			parts[i] = p[:strings.IndexByte(p, '=')+1] + r.Secret(value)
		} else {
			parts[i] = r.loose(p)
		}
	}
	return strings.Join(parts, "&")
}

func (r *Redactor) loose(s string) string {
	return looseValue.ReplaceAllStringFunc(s, func(m string) string {
		p := looseValue.FindStringSubmatch(m)
		return p[1] + r.Secret(p[2])
	})
}
