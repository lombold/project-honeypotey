package world

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

const pageSize = 50

type object = map[string]any

func jsonPage(status int, v any, clues ...string) Page {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		panic(err) // only plain maps, slices and strings are passed in
	}
	return newPage(status, KindAPI, typeJSON, string(b)+"\n", clues...)
}

func (w *World) api(p string, r Request) Page {
	rest := strings.TrimPrefix(strings.TrimPrefix(p, "/api"), "/")
	switch rest {
	case "", "v1":
		return jsonPage(200, object{"service": w.slug + "-api", "version": "1.14.2", "documentation": "/api/v1/openapi.json"}, "/api/v1/openapi.json")
	case "v1/openapi.json":
		return w.openAPI()
	}
	parts := strings.Split(strings.TrimPrefix(rest, "v1/"), "/")
	if !strings.HasPrefix(rest, "v1/") || len(parts) > 2 {
		return apiError(http.StatusNotFound, "resource not found")
	}
	switch parts[0] {
	case "customers", "shipments", "invoices", "employees":
		if len(parts) == 1 {
			return w.records(parts[0], r)
		}
		n, err := strconv.Atoi(parts[1])
		if err != nil || n < 1 {
			return apiError(http.StatusBadRequest, "id must be a positive number")
		}
		return jsonPage(200, w.record(parts[0], n, true), w.recordClues(parts[0], n)...)
	case "admin":
		if !r.Credentials.Has(CredAPI) {
			p := apiError(http.StatusUnauthorized, "missing or expired token")
			p.Header.Set("WWW-Authenticate", `Bearer realm="admin"`)
			return p
		}
		if len(parts) == 2 && (parts[1] == "exports" || parts[1] == "users") {
			return w.adminAPI(parts[1])
		}
		return jsonPage(200, object{"routes": []string{"/api/v1/admin/exports", "/api/v1/admin/users"}}, "/api/v1/admin/exports", "/api/v1/admin/users")
	}
	return apiError(http.StatusNotFound, "resource not found")
}

func apiError(status int, message string) Page {
	p := jsonPage(status, object{"error": message, "status": status})
	if status == http.StatusNotFound {
		p.Kind = KindNotFound
	}
	return p
}

func (w *World) openAPI() Page {
	paths, clues := object{}, []string{}
	add := func(route, summary string, secured bool) {
		get := object{"summary": summary, "responses": object{"200": object{"description": "OK"}}}
		if secured {
			get["security"] = []any{object{"bearer": []string{}}}
		}
		paths[route] = object{"get": get}
		if !strings.Contains(route, "{") {
			clues = append(clues, route)
		}
	}
	for _, name := range []string{"customers", "shipments", "invoices", "employees"} {
		add("/api/v1/"+name, "List "+name+", paginated with cursor", false)
		add("/api/v1/"+name+"/{id}", "One record", false)
	}
	add("/api/v1/admin/exports", "Full database exports. Token from the service account.", true)
	add("/api/v1/admin/users", "Accounts and roles", true)
	return jsonPage(200, object{
		"openapi": "3.0.3",
		"info":    object{"title": w.Company + " API", "version": "1.14.2"},
		"servers": []any{object{"url": "/"}},
		"paths":   paths,
		"components": object{"securitySchemes": object{
			"bearer": object{"type": "apiKey", "in": "header", "name": "Authorization"}}},
	}, clues...)
}

func cursorAt(offset int) string {
	return base64.RawURLEncoding.EncodeToString([]byte("offset:" + strconv.Itoa(offset)))
}

func parseCursor(s string) (offset int, ok bool) {
	if s == "" {
		return 0, true
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return 0, false
	}
	digits, found := strings.CutPrefix(string(b), "offset:")
	n, err := strconv.Atoi(digits)
	return n, found && err == nil && n >= 0 && n < 1<<40
}

// records lists a resource. There is always a next page.
func (w *World) records(resource string, r Request) Page {
	offset, ok := parseCursor(r.Query.Get("cursor"))
	if !ok {
		return apiError(http.StatusBadRequest, "invalid cursor")
	}
	items := make([]object, pageSize)
	for i := range items {
		items[i] = w.record(resource, offset+i+1, false)
	}
	next := "/api/v1/" + resource + "?cursor=" + cursorAt(offset+pageSize)
	clues := []string{next}
	for i := range 3 {
		clues = append(clues, items[i]["self"].(string))
	}
	return jsonPage(200, object{
		"data":            items,
		"estimated_total": 180_000 + w.Rand("total", resource).IntN(900_000),
		"next":            next,
	}, clues...)
}

func (w *World) recordClues(resource string, n int) []string {
	rng := w.Rand("links", resource, strconv.Itoa(n))
	return []string{"/intern/dokumente/" + docID(rng), w.backupFile(rng)}
}

// record invents one entry. It has no phone numbers or full account numbers,
// because random ones could belong to real people.
func (w *World) record(resource string, n int, full bool) object {
	rng := w.Rand("record", resource, strconv.Itoa(n))
	id := strconv.Itoa(n)
	o := object{"id": n, "self": "/api/v1/" + resource + "/" + id, "updated_at": w.day(rng, 300).Format("2006-01-02T15:04:05Z")}
	first, last := pick(rng, firstNames), pick(rng, lastNames)
	switch resource {
	case "customers":
		o["name"] = fmt.Sprintf("Kunde %06d", 100_000+rng.IntN(900_000))
		o["contact"] = first + " " + last
		o["city"] = pick(rng, cities)
		o["credit_limit_chf"] = 1000 * (5 + rng.IntN(400))
		o["account_last4"] = fmt.Sprintf("%04d", rng.IntN(10_000))
	case "shipments":
		o["customer_id"] = 1 + rng.IntN(90_000)
		o["from"], o["to"] = pick(rng, cities), pick(rng, cities)
		o["weight_kg"] = 20 + rng.IntN(22_000)
		o["state"] = pick(rng, []string{"planned", "in_transit", "delivered", "customs_hold"})
	case "invoices":
		o["customer_id"] = 1 + rng.IntN(90_000)
		o["amount_chf"] = float64(5_000+rng.IntN(9_000_000)) / 100
		o["state"] = pick(rng, []string{"open", "paid", "overdue"})
	case "employees":
		o["name"] = first + " " + last
		o["username"] = userName(rng)
		o["department"] = pick(rng, []string{"Disposition", "Lager", "Informatik", "Finanzen", "Personal"})
		o["portal_role"] = pick(rng, []string{"user", "user", "user", "editor", "admin"})
	}
	if full {
		links := w.recordClues(resource, n)
		o["file"], o["last_export"] = links[0], links[1]
	}
	return o
}

func (w *World) adminAPI(name string) Page {
	rng := w.Rand("admin", name)
	if name == "users" {
		users := make([]object, 40)
		for i := range users {
			users[i] = object{"username": userName(rng), "role": pick(rng, []string{"admin", "service", "auditor"}), "mfa": rng.IntN(4) > 0}
		}
		doc := "/intern/dokumente/" + docID(rng)
		return jsonPage(200, object{"users": users, "reset_procedure": doc}, doc)
	}
	exports, clues := make([]object, 15), make([]string, 15)
	for i := range exports {
		clues[i] = w.backupFile(rng)
		exports[i] = object{"file": clues[i], "created_at": w.day(rng, 60).Format("2006-01-02T15:04:05Z"), "rows": 10_000 + rng.IntN(4_000_000)}
	}
	return jsonPage(200, object{"exports": exports}, clues...)
}
