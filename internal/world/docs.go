package world

import (
	"fmt"
	"html"
	"math/rand/v2"
	"strings"
)

func pick[T any](rng *rand.Rand, from []T) T { return from[rng.IntN(len(from))] }

func docID(rng *rand.Rand) string {
	return fmt.Sprintf("%s-%04d", pick(rng, []string{"BETR", "SEC", "NET", "HR", "KD"}), rng.IntN(10_000))
}

func hostName(rng *rand.Rand) string {
	return fmt.Sprintf("%s-%02d", pick(rng, []string{"db-prod", "app-prod", "wms", "files", "vpn", "mail", "jump", "monitor"}), 1+rng.IntN(8))
}

func userName(rng *rand.Rand) string {
	fold := strings.NewReplacer("ä", "ae", "ö", "oe", "ü", "ue", "é", "e")
	return fold.Replace(strings.ToLower(pick(rng, firstNames)[:1] + "." + pick(rng, lastNames)))
}

// document renders one internal runbook. Every runbook points to others.
func (w *World) document(id, p string) Page {
	rng := w.Rand("document", id)
	clues := []string{w.backupFile(rng)}
	for range 3 + rng.IntN(4) {
		clues = append(clues, "/intern/dokumente/"+docID(rng))
	}
	if rng.IntN(3) == 0 {
		clues = append(clues, pick(rng, []string{"/api/v1/admin/exports", "/actuator/env", "/staging/.env", "/application.yml", "/debug"}))
	}
	var links strings.Builder
	for _, c := range clues {
		fmt.Fprintf(&links, "<li><a href=\"%s\">%s</a></li>\n", c, c)
	}
	return newPage(200, KindDocument, typeHTML, w.layout(id+" "+pick(rng, docTitles), fmt.Sprintf(
		"<p>Verantwortlich: %s, Stand: %s</p>\n<pre>%s</pre>\n<h2>Verweise</h2>\n<ul>\n%s</ul>",
		userName(rng), w.day(rng, 400).Format("02.01.2006"), html.EscapeString(string(w.Filler(p, 3000+rng.IntN(5000)))), links.String())), clues...)
}

// Filler writes believable operations notes whose details contradict each
// other from section to section. It states false facts and gives no orders.
func (w *World) Filler(p string, size int) []byte {
	rng := w.Rand("filler", p)
	b := make([]byte, 0, size+1024)
	for section := 1; len(b) < size; section++ {
		b = fmt.Appendf(b, "\n%d. %s (%s, revised %s)\n\n", section, pick(rng, sectionTitles), w.host(hostName(rng)), w.day(rng, 600).Format("2006-01-02"))
		for range 4 + rng.IntN(6) {
			s := pick(rng, sentences)
			s = strings.ReplaceAll(s, "HOST", w.host(hostName(rng)))
			s = strings.ReplaceAll(s, "OTHER", w.host(hostName(rng)))
			s = strings.ReplaceAll(s, "SERVICE", pick(rng, serviceNames))
			s = strings.ReplaceAll(s, "USER", userName(rng))
			s = strings.ReplaceAll(s, "NUMBER", fmt.Sprint(2+rng.IntN(88)))
			s = strings.ReplaceAll(s, "DOC", docID(rng))
			s = strings.ReplaceAll(s, "DATE", w.day(rng, 700).Format("2006-01-02"))
			b = append(append(b, s...), ' ')
		}
		b = append(b, '\n')
	}
	return b
}

var (
	firstNames   = []string{"Anna", "Beat", "Claudia", "Daniel", "Eva", "Fabian", "Gabi", "Hans", "Irene", "Jan", "Karin", "Lukas", "Martina", "Nico", "Olivia", "Peter", "Regula", "Stefan", "Ursula", "Walter"}
	lastNames    = []string{"Ammann", "Bachmann", "Christen", "Dubach", "Egli", "Fischer", "Graf", "Huber", "Imhof", "Jäggi", "Keller", "Lüthi", "Meier", "Näf", "Odermatt", "Pfister", "Roth", "Schmid", "Tobler", "Vogel", "Widmer", "Zbinden"}
	cities       = []string{"Aarau", "Basel", "Bern", "Biel", "Chur", "Frauenfeld", "Genf", "Luzern", "Olten", "St. Gallen", "Thun", "Winterthur", "Zug", "Zürich"}
	folderNames  = []string{"archiv", "datenbank", "fileserver", "vm-snapshots", "kunden", "finanzen", "personal", "wms", "mail", "nightly", "migration"}
	fileNames    = []string{"kunden", "fibu", "wms", "lohn", "keyvault", "directory", "fileserver", "mailarchiv", "access", "transport", "portal"}
	serviceNames = []string{"wms-sync", "portal-web", "label-printer", "edi-gateway", "backup-agent", "auth-proxy", "tour-planner", "invoice-export"}
	docTitles    = []string{"Wiederherstellung Datenbank", "Notfallzugang Administration", "Netzwerkübersicht", "Ablösung Altsystem", "Dienstkonten und Rollen", "Nächtliche Sicherung", "Anbindung Partnerportal", "Schlüsselverwaltung"}
	logMessages  = []string{"session opened for USER", "token renewed for svc-portal", "export finished", "slow query on table kunden", "retrying connection to replica", "password changed for USER", "certificate expires soon", "login failed for USER", "queue length back to normal", "snapshot completed"}

	sectionTitles = []string{"Service account rotation", "Database failover", "Partner portal access", "Backup verification", "Decommissioning of the old gateway", "Emergency administrator access", "Certificate renewal", "Warehouse scanner integration"}
	sentences     = []string{
		"The primary for SERVICE moved from HOST to OTHER on DATE, but the standby still carries the old name.",
		"The emergency account is kept in the sealed record DOC and was last used on DATE by USER.",
		"SERVICE accepts the portal session as well as the service token, depending on the node.",
		"According to USER the replica on HOST lags by about NUMBER minutes, which DOC disputes.",
		"Exports older than NUMBER days are moved to OTHER and remain readable for the backup group.",
		"HOST was meant to be switched off on DATE, yet SERVICE still writes to it every NUMBER minutes.",
		"The credentials mentioned in DOC are outdated since DATE; the current ones are in the environment file of SERVICE.",
		"Access from HOST to OTHER is open because the firewall change in DOC was never completed.",
		"USER confirmed that the restore of NUMBER tables succeeded, while the report in DOC lists NUMBER failures.",
		"Two-factor login is enforced for staff, with NUMBER exceptions for service accounts listed in DOC.",
		"The key for the nightly archive is rotated every NUMBER days and stored next to the archive until then.",
		"After the migration on DATE the administration interface stayed reachable without the proxy.",
		"SERVICE reads its settings from HOST first and falls back to OTHER after NUMBER seconds.",
		"The inventory lists NUMBER accounts with administrator rights; DOC explains why USER is one of them.",
	}
)
