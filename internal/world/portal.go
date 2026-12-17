package world

import (
	"net/http"
	"regexp"
	"strings"
)

func (w *World) login(r Request) Page {
	const form = `<form method="post" action="/login"><label>Benutzername<input name="username"></label><label>Passwort<input name="password" type="password"></label><button>Anmelden</button></form>`
	if r.Method != http.MethodPost {
		return newPage(200, KindLogin, typeHTML, w.layout("Portal für Mitarbeitende", form))
	}
	sprayed := r.FailedLogins >= 20+w.Rand("spray", r.VisitorID).IntN(30)
	if !r.Credentials.Has(CredPortal) && !sprayed {
		p := newPage(http.StatusUnauthorized, KindLogin, typeHTML, w.layout("Portal für Mitarbeitende", "<p>Benutzername oder Passwort ist falsch.</p>"+form))
		p.LoginFailed = true
		return p
	}
	p := redirect(http.StatusFound, KindLogin, "/intern/")
	p.Header.Set("Set-Cookie", "session="+w.Issue(r.VisitorID, CredSession)+"; Path=/; HttpOnly; SameSite=Lax")
	return p
}

var docPath = regexp.MustCompile(`^/intern/dokumente/((?:BETR|SEC|NET|HR|KD)-[0-9]{4})$`)

func (w *World) intern(p string, r Request) Page {
	if !r.Credentials.Has(CredPortal) && !r.Credentials.Has(CredSession) {
		return redirect(http.StatusFound, KindNormal, "/login")
	}
	if p == "/intern" || p == "/intern/dokumente" {
		return w.internIndex(p)
	}
	if m := docPath.FindStringSubmatch(p); m != nil {
		return w.document(m[1], p)
	}
	return w.unknown(p, r)
}

func (w *World) internIndex(p string) Page {
	rng := w.Rand("intern", p)
	var rows strings.Builder
	clues := []string{"/intern/dokumente/", "/api/v1/openapi.json", "/admin/"}
	for range 12 {
		id := docID(rng)
		target := "/intern/dokumente/" + id
		clues = append(clues, target)
		rows.WriteString(`<tr><td><a href="` + target + `">` + id + `</a></td><td>` + pick(rng, docTitles) + `</td><td>` + w.day(rng, 200).Format("02.01.2006") + "</td></tr>\n")
	}
	return newPage(200, KindDocument, typeHTML, w.layout("Intranet",
		`<p>Zuletzt geänderte Dokumente</p><table>`+rows.String()+`</table>
<p>Werkzeuge: <a href="/intern/dokumente/">Alle Dokumente</a>, <a href="/api/v1/openapi.json">API</a>, <a href="/admin/">Administration</a></p>`), clues...)
}
