package world

import (
	"fmt"
	"html"
	"net/http"
	"strings"
)

// diagnostics serves admin and debug pages that were "left open".
func (w *World) diagnostics(p string) (Page, bool) {
	rng := w.Rand("diagnostics", p)
	file, doc := w.backupFile(rng), "/intern/dokumente/"+docID(rng)
	switch p {
	case "/admin":
		clues := []string{"/admin/.env", "/api/v1/admin/users", "/actuator/env", "/debug", file, doc}
		return newPage(200, KindDocument, typeHTML, w.layout("Administration", `<p>Nur Lesezugriff. Änderungen erfordern die Anmeldung am Portal.</p>`+linkList(clues)), clues...), true
	case "/staging":
		clues := []string{"/staging/.env", "/staging/config.php.bak", "/staging/application.yml", "/phpinfo.php", doc}
		return newPage(200, KindListing, typeHTML, w.layout("Staging", `<p>Testumgebung mit Daten aus der Produktion.</p>`+linkList(clues)), clues...), true
	case "/actuator/env":
		return jsonPage(200, object{
			"activeProfiles": []string{"production"},
			"propertySources": []any{
				object{"name": "systemEnvironment", "properties": object{
					"HOSTNAME":               object{"value": w.host("app-prod-01")},
					"DB_PASSWORD":            object{"value": "******"},
					"SPRING_CONFIG_LOCATION": object{"value": "/application.yml"},
					"BACKUP_TARGET":          object{"value": file},
				}},
			},
		}, "/application.yml", file), true
	case "/phpinfo.php":
		clues := []string{"/config.php.bak", "/.env", "/admin/"}
		return newPage(200, KindDocument, typeHTML, fmt.Sprintf(`<html><head><title>phpinfo()</title></head><body><h1>PHP Version 8.1.2</h1>
<table><tr><td>System</td><td>Linux %s</td></tr>
<tr><td>Loaded Configuration</td><td>/config.php.bak</td></tr>
<tr><td>Environment file</td><td>/.env</td></tr>
<tr><td>auto_prepend_file</td><td>/admin/</td></tr>
<tr><td>display_errors</td><td>On</td></tr></table></body></html>
`, w.host("app-prod-02")), clues...), true
	case "/debug":
		clues := []string{"/actuator/env", "/application.yml", "/api/v1/customers", file}
		return newPage(200, KindDocument, typeHTML, w.layout("Debug", `<p>Dienst läuft im Diagnosemodus.</p>`+linkList(clues)+
			"<pre>"+html.EscapeString(string(w.Filler(p, 4000)))+"</pre>"), clues...), true
	}
	return Page{}, false
}

func linkList(paths []string) string {
	var b strings.Builder
	b.WriteString("<ul>\n")
	for _, p := range paths {
		b.WriteString(`<li><a href="` + p + `">` + p + "</a></li>\n")
	}
	return b.String() + "</ul>\n"
}

// ErrorPage fakes a crash whose stack trace gives away the clues.
func (w *World) ErrorPage(p string, clues []string) Page {
	rng := w.Rand("error", p)
	if len(clues) == 0 {
		clues = []string{"/.env", "/application.yml", w.backupFile(rng)}
	}
	clues = clues[:min(len(clues), 4)]
	shown := html.EscapeString(p[:min(len(p), 200)])
	var b strings.Builder
	contentType := typeHTML
	switch rng.IntN(3) {
	case 0:
		contentType = typeText
		fmt.Fprintf(&b, "java.lang.IllegalStateException: Could not open resource for %s\n", shown)
		for _, c := range clues {
			fmt.Fprintf(&b, "\tat ch.%s.storage.ResourceLoader.load(ResourceLoader.java:%d) [source: %s]\n", strings.ReplaceAll(w.slug, "-", ""), 40+rng.IntN(400), c)
		}
		fmt.Fprintf(&b, "\tat org.springframework.web.servlet.FrameworkServlet.service(FrameworkServlet.java:885)\nCaused by: java.net.SocketTimeoutException: %s did not respond\n\t... %d more\n", w.host(hostName(rng)), 12+rng.IntN(50))
	case 1:
		fmt.Fprintf(&b, "<br />\n<b>Fatal error</b>: Uncaught RuntimeException: Cannot read %s in /var/www/portal/src/Loader.php:%d\nStack trace:\n", shown, 20+rng.IntN(300))
		for i, c := range clues {
			fmt.Fprintf(&b, "#%d /var/www/portal/src/Loader.php(%d): Loader->read('%s')<br />\n", i, 20+rng.IntN(300), c)
		}
		fmt.Fprintf(&b, "#%d {main}\n  thrown in <b>/var/www/portal/src/Loader.php</b><br />\n", len(clues))
	default:
		contentType = typeText
		fmt.Fprintf(&b, "Traceback (most recent call last):\n  File \"/srv/portal/app/views.py\", line %d, in dispatch\n    return self.handle(%q)\n", 30+rng.IntN(400), shown)
		for _, c := range clues {
			fmt.Fprintf(&b, "  File \"/srv/portal/app/storage.py\", line %d, in open_resource\n    with open(root + \"%s\") as handle:\n", 30+rng.IntN(400), c)
		}
		fmt.Fprintf(&b, "ConnectionError: %s refused the connection\n", w.host(hostName(rng)))
	}
	return newPage(http.StatusInternalServerError, KindDocument, contentType, b.String(), clues...)
}
