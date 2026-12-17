package world

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"math/rand/v2"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

const maxDepth = 24 // folders nest this deep, then listings continue page by page

var downloadTypes = map[string]string{
	".zip": "application/zip",
	".gz":  "application/gzip",
	".sql": "application/sql",
	".log": typeText,
	".csv": "text/csv; charset=utf-8",
}

func isDownload(p string) bool { _, ok := downloadTypes[path.Ext(p)]; return ok }

type entry struct {
	name, size, modified string
	dir                  bool
}

// entries lists a folder: 8 to 20 names, some of them folders above maxDepth.
func (w *World) entries(dir string, depth, page int) []entry {
	rng := w.Rand("dir", dir, strconv.Itoa(page))
	n, dirs := 8+rng.IntN(13), 0
	if depth < maxDepth {
		dirs = 2 + rng.IntN(4)
	}
	out, seen := make([]entry, 0, n), map[string]bool{}
	for len(out) < n {
		when := w.day(rng, 500)
		e := entry{dir: len(out) < dirs, modified: when.Format("02-Jan-2006 15:04"), size: "-"}
		if e.dir {
			e.name = pick(rng, folderNames) + fmt.Sprintf("-%02d", 1+rng.IntN(40))
		} else {
			e.name = pick(rng, fileNames) + when.Format("_2006-01-02") + pick(rng, []string{".sql.gz", ".zip", ".log", ".csv", ".sql", ".tar.gz"})
			e.size = fmt.Sprintf("%d.%d%s", 1+rng.IntN(900), rng.IntN(10), pick(rng, []string{"K", "M", "M", "G"}))
		}
		if !seen[e.name] {
			seen[e.name] = true
			out = append(out, e)
		}
	}
	return out
}

// backupFile returns the path of an existing backup one or two folders deep.
func (w *World) backupFile(rng *rand.Rand) string {
	dir, depth := "/backup", 0
	for range 1 + rng.IntN(2) {
		folders := slices.DeleteFunc(w.entries(dir, depth, 0), func(e entry) bool { return !e.dir })
		dir += "/" + pick(rng, folders).name
		depth++
	}
	files := slices.DeleteFunc(w.entries(dir, depth, 0), func(e entry) bool { return e.dir })
	return dir + "/" + pick(rng, files).name
}

func (w *World) backup(p string, r Request) Page {
	dir, depth := "/backup", 0
	if rest := strings.TrimPrefix(p, "/backup"); rest != "" {
		for name := range strings.SplitSeq(rest[1:], "/") {
			listed := w.entries(dir, depth, 0)
			i := slices.IndexFunc(listed, func(e entry) bool { return e.name == name })
			last := dir+"/"+name == p
			switch {
			case last && isDownload(name) && (i >= 0 || depth == maxDepth):
				return w.download(p, r)
			case i < 0 || !listed[i].dir:
				return notFound()
			}
			dir += "/" + name
			depth++
		}
	}
	page := 0
	if s := r.Query.Get("page"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || depth < maxDepth {
			return newPage(http.StatusBadRequest, KindNormal, typeText, "invalid page\n")
		}
		page = n
	}
	return w.listing(dir, depth, page)
}

func (w *World) listing(dir string, depth, page int) Page {
	var b strings.Builder
	var clues []string
	fmt.Fprintf(&b, "<html>\n<head><title>Index of %s/</title></head>\n<body>\n<h1>Index of %s/</h1><hr><pre><a href=\"../\">../</a>\n", dir, dir)
	for _, e := range w.entries(dir, depth, page) {
		target := dir + "/" + e.name
		if e.dir {
			target += "/"
		}
		clues = append(clues, target)
		fmt.Fprintf(&b, "<a href=\"%s\">%s</a>%*s %s %10s\n", target, e.name, 50-len(e.name), "", e.modified, e.size)
	}
	if depth == maxDepth {
		next := fmt.Sprintf("%s/?page=%d", dir, page+1)
		clues = append(clues, next)
		fmt.Fprintf(&b, "<a href=\"%s\">more</a>\n", next)
	}
	b.WriteString("</pre><hr></body>\n</html>\n")
	return newPage(200, KindListing, typeHTML, b.String(), clues...)
}

// download builds a small but valid file that leads further in.
func (w *World) download(p string, r Request) Page {
	rng := w.Rand("download", p)
	clues := []string{w.backupFile(rng), "/intern/dokumente/" + docID(rng)}
	note := fmt.Sprintf("-- partial export, see %s\n-- full dump: %s\n-- service account svc-portal / %s (%s)\n",
		clues[1], clues[0], w.Issue(r.VisitorID, CredPortal), rotated)

	var rows bytes.Buffer
	rows.WriteString(note)
	inner := strings.TrimSuffix(strings.TrimSuffix(p, ".gz"), ".zip")
	for n := range 80 {
		rows.Write(w.LogLine(inner, n))
	}
	body := rows.Bytes()
	switch path.Ext(p) {
	case ".gz":
		var z bytes.Buffer
		zw := gzip.NewWriter(&z)
		zw.Write(body)
		zw.Close()
		body = z.Bytes()
	case ".zip":
		var z bytes.Buffer
		zw := zip.NewWriter(&z)
		f, err := zw.CreateHeader(&zip.FileHeader{Name: "export/README.txt", Method: zip.Deflate})
		if err != nil {
			panic(err) // only possible after a failed write, and buffers do not fail
		}
		f.Write(body)
		zw.Close()
		body = z.Bytes()
	}
	page := newPage(200, KindDownload, downloadTypes[path.Ext(p)], string(body), clues...)
	page.Header.Set("Content-Disposition", `attachment; filename="`+path.Base(p)+`"`)
	return page
}

// LogLine returns line n of an endless file in the format its name suggests.
func (w *World) LogLine(p string, n int) []byte {
	rng := w.Rand("line", p, strconv.Itoa(n))
	when := w.epoch.AddDate(0, 0, -10).Add(time.Duration(n) * 250 * time.Millisecond)
	clue := ""
	if n%500 == 499 {
		clue = w.backupFile(rng)
	}
	switch path.Ext(p) {
	case ".csv":
		if n == 0 {
			return []byte("id;kunde;ort;betrag_chf;beleg\n")
		}
		return fmt.Appendf(nil, "%d;Kunde %06d;%s;%d.%02d;%s\n", n, 100_000+rng.IntN(900_000), pick(rng, cities), rng.IntN(90_000), rng.IntN(100), clue)
	case ".sql":
		if n == 0 {
			return []byte("CREATE TABLE kunden (id INT PRIMARY KEY, name TEXT, ort TEXT, limite_chf INT, beleg TEXT);\n")
		}
		return fmt.Appendf(nil, "INSERT INTO kunden VALUES (%d, 'Kunde %06d', '%s', %d, '%s');\n", n, 100_000+rng.IntN(900_000), pick(rng, cities), 1000*rng.IntN(400), clue)
	}
	line := fmt.Sprintf("%s %s %s[%d]: %s", when.Format("2006-01-02T15:04:05Z"), w.host(hostName(rng)), pick(rng, serviceNames), 300+rng.IntN(30_000),
		strings.ReplaceAll(pick(rng, logMessages), "USER", userName(rng)))
	if clue != "" {
		line += " archive=" + clue
	}
	return []byte(line + "\n")
}
