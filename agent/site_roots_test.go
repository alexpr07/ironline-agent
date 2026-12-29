package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestSiteRootMapping(t *testing.T) {
	roots, err := siteRoots("WWW.example.com=/var/www/example,shop.example.com=/srv/www/shop")
	if err != nil || roots["www.example.com"] != "/var/www/example" || roots["shop.example.com"] != "/srv/www/shop" {
		t.Fatalf("valid mappings: %v %v", roots, err)
	}
	for _, raw := range []string{
		"*.example=/var/www/site", "127.0.0.1=/var/www/site", "[::1]=/var/www/site", "bad..site=/var/www/site",
		"unrecorded=/var/www/site", "host.=/var/www/site", "K.example=/var/www/site", "host=/", "host=/var/www", "host=/srv/www",
		"host=/etc/www", "host=/usr/www", "host=/var/lib/ironline/site", "host=relative", "host=/srv/../srv/site",
		"host=/srv/site/", "host=/srv/my site", " host=/srv/site", "host=/srv/site,", "host=/srv/one,HOST=/srv/two",
	} {
		if _, err := siteRoots(raw); err == nil || strings.Contains(err.Error(), raw) {
			t.Errorf("invalid config accepted or echoed: %q", raw)
		}
	}
	var batch []string
	for i := range 65 {
		batch = append(batch, fmt.Sprintf("site%d.example=/var/www/site%d", i, i))
	}
	if _, err := siteRoots(strings.Join(batch[:64], ",")); err != nil {
		t.Fatal(err)
	}
	if _, err := siteRoots(strings.Join(batch, ",")); err == nil {
		t.Fatal("expected site cap")
	}
}

func TestDigestFileChecksUseExactMappedReads(t *testing.T) {
	now := time.Now()
	server := profile{mode: "monitor", role: "web", hunter: &hunterPolicy{DigestSeconds: 120, MaxItems: 30, MaxBytes: 12288}}
	state := &hunterState{siteRoots: map[string]string{"mapped.example": "/fixture/private-docroot"}}
	addr := netip.MustParseAddr("8.8.8.8")
	for _, entry := range []struct{ method, site, target string }{
		{"GET", "mapped.example", "/.env"}, {"HEAD", "mapped.example", "/auth.json"}, {"GET", "mapped.example", "/%2enpmrc"},
		{"GET", "mapped.example", "/wp-config.php?x=1"}, {"POST", "mapped.example", "/.git/config"}, {"GET", "other.example", "/.env"},
	} {
		id := state.webCheck(addr, entry.target, entry.method, entry.site, "fixture-agent", now)
		state.mu.Lock()
		row := state.pendingWeb[id]
		delete(state.pendingWeb, id)
		state.mu.Unlock()
		row.item["status"] = 404
		state.add(row.item, addr, now)
	}
	var digest struct{ Items []hunterItem }
	data := state.investigation(server, now.Add(time.Second))
	if err := json.Unmarshal(data, &digest); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "private-docroot") || strings.Contains(string(data), "_file_exact") {
		t.Fatalf("private check data escaped: %s", data)
	}
	checks := 0
	for _, item := range digest.Items {
		if _, ok := item["file_check"]; ok {
			checks++
			if item["site"] != "mapped.example" || (item["route"] != "/.env" && item["route"] != "/auth.json") ||
				item["file_check"] != "unknown" || item["file_checked_at"].(float64) < float64(now.Unix()) {
				t.Fatalf("unexpected file check: %+v", item)
			}
		}
	}
	if checks != 2 {
		t.Fatalf("expected two exact checks, got %d: %s", checks, data)
	}
}

func TestFileCheckMemoizesBySiteAndRoute(t *testing.T) {
	roots := map[string]string{"one.example": "/srv/www/one"}
	item := func(site string) hunterItem {
		return hunterItem{"type": "web", "route": "/.git/config", "site": site, "method": "GET"}
	}
	items := []hunterItem{item("one.example"), item("one.example"), item("other.example"), item("one.example")}
	calls := 0
	annotateFileChecks(items, map[int]bool{0: true, 1: true, 2: true}, roots, func(root, rel string) string {
		calls++
		if root != roots["one.example"] || rel != ".git/config" {
			t.Fatalf("unexpected lookup: %q %q", root, rel)
		}
		return "present"
	})
	if calls != 1 || items[0]["file_check"] != "present" || items[0]["file_checked_at"] != items[1]["file_checked_at"] ||
		items[2]["file_check"] != nil || items[3]["file_check"] != nil {
		t.Fatalf("unexpected annotations: %+v", items)
	}
}

func TestUnavailableFileCheckSlotDoesNotHoldDigest(t *testing.T) {
	fileCheckSlot <- struct{}{}
	defer func() { <-fileCheckSlot }()
	input := []hunterItem{{"site": "shop.example", "route": "/.env", "method": "GET"}}
	out := boundedFileChecks(input, map[int]bool{0: true}, map[string]string{"shop.example": "/unused"})
	if out[0]["file_check"] != "unknown" || out[0]["file_checked_at"] == nil {
		t.Fatalf("busy check worker yielded %+v", out)
	}
}
