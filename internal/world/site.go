package world

import (
	"bytes"
	"fmt"
	"html"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
)

// CredSet holds the kinds of credential a request presented.
type CredSet uint8

func (s CredSet) Has(k CredKind) bool { return s&(1<<k) != 0 }

type Request struct {
	Method, Path string
	Query, Form  url.Values
	VisitorID    string
	Credentials  CredSet
	FailedLogins int
}

// Kind describes a page so that a fitting trap can be chosen.
type Kind int

const (
	KindNormal Kind = iota
	KindNotFound
	KindSecret
	KindListing
	KindDocument
	KindAPI
	KindLogin
	KindDownload
)

type Page struct {
	Status      int
	Header      http.Header
	Body        []byte
	Kind        Kind
	Clues       []string // paths on this host that lead further in
	LoginFailed bool
}

const (
	typeHTML = "text/html; charset=utf-8"
	typeText = "text/plain; charset=utf-8"
	typeJSON = "application/json"
)

func newPage(status int, kind Kind, contentType, body string, clues ...string) Page {
	return Page{Status: status, Kind: kind, Header: http.Header{"Content-Type": {contentType}}, Body: []byte(body), Clues: clues}
}

func redirect(status int, kind Kind, to string) Page {
	p := newPage(status, kind, typeHTML, "<html><body>Weiterleitung nach "+to+"</body></html>\n", to)
	p.Header.Set("Location", to)
	return p
}

// NotFound returns a plain 404 page.
func NotFound() Page { return notFound() }

func notFound() Page {
	return newPage(http.StatusNotFound, KindNotFound, typeHTML,
		"<html>\n<head><title>404 Not Found</title></head>\n<body>\n<center><h1>404 Not Found</h1></center>\n<hr><center>nginx</center>\n</body>\n</html>\n")
}

// Respond renders the fake company's answer to a request.
func (w *World) Respond(r Request) Page {
	p := path.Clean("/" + r.Path)
	if len(p) > 2048 {
		return notFound()
	}
	switch p {
	case "/":
		return w.home()
	case "/leistungen":
		return w.services()
	case "/kontakt":
		return w.contact()
	case "/style.css":
		return newPage(200, KindNormal, "text/css; charset=utf-8", stylesheet)
	case "/favicon.ico":
		return newPage(200, KindNormal, "image/png", favicon())
	case "/robots.txt":
		return w.robots()
	case "/login":
		return w.login(r)
	}
	if page, ok := w.secretFile(p, r); ok {
		return page
	}
	if page, ok := w.diagnostics(p); ok {
		return page
	}
	switch area, _, _ := strings.Cut(p[1:], "/"); area {
	case "intern":
		return w.intern(p, r)
	case "api":
		return w.api(p, r)
	case "backup":
		return w.backup(p, r)
	}
	return w.unknown(p, r)
}

// unknown answers guessed paths. Most do not exist. If all of them did,
// scanning tools would recognise the pattern and filter it out.
func (w *World) unknown(p string, r Request) Page {
	rng := w.Rand("unknown", p)
	if rng.Float64() >= 0.12 {
		return notFound()
	}
	switch rng.IntN(4) {
	case 0:
		return redirect(http.StatusMovedPermanently, KindNormal, "/intern/")
	case 1:
		page := newPage(http.StatusUnauthorized, KindNormal, typeHTML, w.layout("Anmeldung erforderlich", "<p>Bitte melden Sie sich an.</p>"))
		page.Header.Set("WWW-Authenticate", `Basic realm="`+w.slug+`"`)
		return page
	case 2:
		return newPage(http.StatusForbidden, KindNormal, typeHTML, w.layout("Kein Zugriff", "<p>Ihr Konto hat keine Berechtigung für diese Seite.</p>"))
	}
	if isDownload(p) {
		return w.download(p, r)
	}
	doc, file := docID(rng), w.backupFile(rng)
	return newPage(200, KindDocument, typeHTML, w.layout("Wartungsseite", fmt.Sprintf(
		`<p>Interner Dienst %s, Stand %s.</p><ul><li><a href="/intern/dokumente/%s">%s</a></li><li><a href="%s">Letzte Sicherung</a></li></ul>`,
		w.host(hostName(rng)), w.day(rng, 90).Format("02.01.2006"), doc, doc, file)),
		"/intern/dokumente/"+doc, file)
}

func (w *World) layout(title, body string) string {
	company := html.EscapeString(w.Company)
	return `<!doctype html>
<html lang="de">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>` + html.EscapeString(title) + ` | ` + company + `</title>
<link rel="stylesheet" href="/style.css"><link rel="icon" href="/favicon.ico"></head>
<body>
<header><strong>` + company + `</strong>
<nav><a href="/">Start</a> <a href="/leistungen">Leistungen</a> <a href="/kontakt">Kontakt</a> <a href="/login">Mitarbeitende</a></nav></header>
<main><h1>` + html.EscapeString(title) + `</h1>
` + body + `
</main>
<footer>` + company + `</footer>
</body>
</html>
`
}

func (w *World) home() Page {
	return newPage(200, KindNormal, typeHTML, w.layout("Logistik, die ankommt",
		`<p>Wir transportieren, lagern und kommissionieren für Handel und Industrie in der ganzen Schweiz.</p>
<p>Planen Sie Ihren nächsten Transport mit uns. Unsere <a href="/leistungen">Leistungen</a> im Überblick.</p>`))
}

func (w *World) services() Page {
	return newPage(200, KindNormal, typeHTML, w.layout("Leistungen",
		`<ul><li>Stückgut und Teilladungen</li><li>Temperaturgeführte Transporte</li><li>Lagerung und Kommissionierung</li><li>Zollabwicklung</li></ul>
<p>Fragen? Schreiben Sie uns über die Seite <a href="/kontakt">Kontakt</a>.</p>`))
}

func (w *World) contact() Page {
	return newPage(200, KindNormal, typeHTML, w.layout("Kontakt",
		`<p>Unser Kundendienst ist von Montag bis Freitag, 7 bis 17 Uhr, für Sie da.</p>
<p>Kundinnen und Kunden erreichen ihre Ansprechperson direkt über die Auftragsbestätigung.</p>`))
}

func (w *World) robots() Page {
	areas := []string{"/admin/", "/backup/", "/staging/", "/intern/", "/api/"}
	return newPage(200, KindNormal, typeText, "User-agent: *\nDisallow: "+strings.Join(areas, "\nDisallow: ")+"\n", areas...)
}

// day returns a date up to maxBack days before the world's reference date.
func (w *World) day(r interface{ IntN(int) int }, maxBack int) time.Time {
	return w.epoch.Add(-time.Duration(r.IntN(maxBack*24*3600)) * time.Second)
}

// favicon is a white mountain on a dark square.
var favicon = sync.OnceValue(func() string {
	const size = 16
	img := image.NewPaletted(image.Rect(0, 0, size, size), color.Palette{color.RGBA{0x22, 0x33, 0x44, 0xff}, color.White})
	for y := 4; y < 12; y++ {
		for x := size/2 - (y - 3); x < size/2+(y-3); x++ {
			img.SetColorIndex(x, y, 1)
		}
	}
	var b bytes.Buffer
	png.Encode(&b, img)
	return b.String()
})

const stylesheet = `body{font:16px/1.5 system-ui,sans-serif;margin:0;color:#223}
header,footer{background:#234;color:#fff;padding:1rem 2rem}
header a{color:#fff;margin-left:1rem}
main{max-width:60rem;margin:2rem auto;padding:0 1rem}
table{border-collapse:collapse}td,th{padding:.3rem .8rem;border-bottom:1px solid #ccd;text-align:left}
input{display:block;margin:.3rem 0 1rem;padding:.4rem}
`
