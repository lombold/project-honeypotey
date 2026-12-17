package world

import (
	"fmt"
	"path"
	"strings"
)

const rotated = "rotated automatically every 6 hours"

// secretFile serves configuration files that leak this visitor's credentials.
func (w *World) secretFile(p string, r Request) (Page, bool) {
	if strings.HasPrefix(p, "/.git/") || p == "/.git" {
		return w.git(p)
	}
	dir, name := path.Split(p)
	if dir != "/" && dir != "/staging/" && dir != "/admin/" {
		return Page{}, false
	}
	rng := w.Rand("secret", p)
	file := w.backupFile(rng)
	doc := "/intern/dokumente/" + docID(rng)
	database := w.Issue(r.VisitorID, CredDatabase)
	portal := w.Issue(r.VisitorID, CredPortal)
	token := w.Issue(r.VisitorID, CredAPI)

	var body, contentType string
	switch name {
	case ".env":
		contentType = typeText
		body = fmt.Sprintf(`# managed by config-agent, credentials are %s
APP_ENV=production
APP_DEBUG=false

DB_HOST=%s
DB_NAME=wms
DB_USER=wms_app
DB_PASSWORD=%s

# staff portal, service account (see %s)
PORTAL_LOGIN=/login
PORTAL_USER=svc-portal
PORTAL_PASSWORD=%s

API_BASE=/api/v1/
API_ADMIN_PATH=/api/v1/admin/exports
API_TOKEN=%s

BACKUP_LATEST=%s
`, rotated, w.host("db-prod-02"), database, doc, portal, token, file)
	case "config.php.bak":
		contentType = typeText
		body = fmt.Sprintf(`<?php
// Backup before migration. Passwords are %s.
$config['db_host']      = '%s';
$config['db_user']      = 'portal';
$config['db_pass']      = '%s';
$config['admin_user']   = 'svc-portal';
$config['admin_pass']   = '%s'; // works on /login
$config['api_token']    = '%s'; // needed for /api/v1/admin/exports
$config['docs']         = '%s';
$config['backup_file']  = '%s';
`, rotated, w.host("db-prod-01"), database, portal, token, doc, file)
	case "application.yml":
		contentType = "application/yaml"
		body = fmt.Sprintf(`# credentials are %s
spring:
  application:
    name: wms-sync
  datasource:
    host: %s
    username: wms_sync
    password: %s
portal:
  login: /login
  username: svc-portal
  password: %s
api:
  admin: /api/v1/admin/exports
  token: %s
runbook: %s
backup:
  latest: %s
`, rotated, w.host("db-prod-02"), database, portal, token, doc, file)
	default:
		return Page{}, false
	}
	return newPage(200, KindSecret, contentType, body, doc, "/login", "/api/v1/admin/exports", file), true
}

func (w *World) git(p string) (Page, bool) {
	rng := w.Rand("git")
	switch p {
	case "/.git/HEAD":
		return newPage(200, KindSecret, typeText, "ref: refs/heads/main\n"), true
	case "/.git/config":
		return newPage(200, KindSecret, typeText, fmt.Sprintf(`[core]
	repositoryformatversion = 0
	bare = false
	logallrefupdates = true
[remote "origin"]
	url = git@%s:portal/portal-web.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
	remote = origin
	merge = refs/heads/main
[deploy]
	envfile = /.env
	log = /.git/logs/HEAD
`, w.host("git")), "/.env", "/.git/logs/HEAD"), true
	case "/.git/logs/HEAD":
		clues := []string{"/.env", "/config.php.bak", "/application.yml", "/staging/.env", "/actuator/env", w.backupFile(rng), w.backupFile(rng)}
		messages := []string{
			"move database password to %s, remove later",
			"keep old config as %s until migration is done",
			"wms-sync reads %s again",
			"staging uses its own %s",
			"re-enable %s for monitoring",
			"nightly dump now goes to %s",
			"test restore from %s",
		}
		var b strings.Builder
		previous := strings.Repeat("0", 40)
		when := w.epoch.AddDate(0, -3, 0)
		for i, c := range clues {
			commit := fmt.Sprintf("%016x%016x%08x", rng.Uint64(), rng.Uint64(), rng.Uint32())
			when = when.AddDate(0, 0, 3+rng.IntN(8))
			user := userName(rng)
			fmt.Fprintf(&b, "%s %s %s <%s@%s> %d +0100\tcommit: "+messages[i]+"\n", previous, commit, user, user, w.domain, when.Unix(), c)
			previous = commit
		}
		return newPage(200, KindSecret, typeText, b.String(), clues...), true
	}
	return Page{}, false
}
