package main

import (
	"context"
	"testing"
	"time"
)

func TestParamHelpers(t *testing.T) {
	params := map[string]any{
		"key":   "passwordauthentication",
		"value": []any{"yes", "true"},
		"min":   float64(3),
		"bad":   struct{}{},
	}
	if got := paramString(params, "key", "fallback"); got != "passwordauthentication" {
		t.Fatalf("paramString: %q", got)
	}
	if got := paramString(params, "missing", "fallback"); got != "fallback" {
		t.Fatalf("paramString fallback: %q", got)
	}
	if got := paramString(params, "bad", "fallback"); got != "fallback" {
		t.Fatalf("paramString wrong type must fall back: %q", got)
	}
	list := paramList(params, "value")
	if len(list) != 2 || list[0] != "yes" {
		t.Fatalf("paramList: %v", list)
	}
	if paramList(params, "key") != nil {
		t.Fatal("paramList on non-array must be nil")
	}
	if got := paramInt(params, "min", 1); got != 3 {
		t.Fatalf("paramInt: %d", got)
	}
	if got := paramInt(params, "missing", 7); got != 7 {
		t.Fatalf("paramInt fallback: %d", got)
	}
}

func TestSubjectHashStable(t *testing.T) {
	a := subjectHash("mysql")
	if subjectHash("mysql") != a {
		t.Fatal("subject hash must be deterministic")
	}
	if subjectHash("redis") == a {
		t.Fatal("distinct inputs must not collide in this test set")
	}
	if len(a) != 18 {
		t.Fatalf("hash length: %q", a)
	}
}

func TestListenerExposure(t *testing.T) {
	check := advisorCheck{ID: "exposed-database", Primitive: "listener_exposure",
		Params: map[string]any{"services": []any{"mysqld", "redis-server"}}}
	listeners := []listeningPort{
		{Proto: "tcp", Port: 3306, Comm: "mysqld"},
		{Proto: "tcp", Port: 443, Comm: "nginx"},
		{Proto: "tcp", Port: 6379, Comm: "redis-server"},
	}
	results := auditListenerExposure(context.Background(), check, listeners)
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	for _, result := range results {
		if result.Outcome != "fail" {
			t.Fatalf("public listener must fail: %+v", result)
		}
		if result.Coverage != "complete" {
			t.Fatalf("listener evidence is complete: %+v", result)
		}
	}
	if results[0].Subject != "tcp/3306" {
		t.Fatalf("subject must be proto/port: %q", results[0].Subject)
	}

	// no watched services → pass with detail
	clean := auditListenerExposure(context.Background(), check, []listeningPort{{Proto: "tcp", Port: 443, Comm: "nginx"}})
	if len(clean) != 1 || clean[0].Outcome != "pass" {
		t.Fatalf("no watched services must pass: %+v", clean)
	}

	// empty service list → no results at all (misconfigured check)
	empty := auditListenerExposure(context.Background(), advisorCheck{ID: "x", Params: map[string]any{}}, listeners)
	if empty != nil {
		t.Fatalf("empty services must yield nothing: %+v", empty)
	}
}

func TestDockerExposure(t *testing.T) {
	check := advisorCheck{ID: "docker-firewall-bypass"}
	exposed := []listeningPort{{Proto: "tcp", Port: 8080, Comm: "docker-proxy"}}
	results := auditDockerExposure(context.Background(), check, exposed)
	if len(results) != 1 || results[0].Outcome != "fail" {
		t.Fatalf("docker-proxy public bind must fail: %+v", results)
	}
	clean := auditDockerExposure(context.Background(), check, []listeningPort{{Proto: "tcp", Port: 443, Comm: "nginx"}})
	if len(clean) != 1 || clean[0].Outcome != "pass" {
		t.Fatalf("no docker listeners must pass: %+v", clean)
	}
}

func TestEOLOS(t *testing.T) {
	check := advisorCheck{ID: "eol-os"}
	// known eol release in the past
	past := auditEOLOS(context.Background(), check, "ubuntu 18.04")
	if len(past) != 1 || past[0].Outcome != "fail" {
		t.Fatalf("ubuntu 18.04 must fail: %+v", past)
	}
	// supported release
	current := auditEOLOS(context.Background(), check, "ubuntu 24.04")
	if len(current) != 1 || current[0].Outcome != "pass" {
		t.Fatalf("ubuntu 24.04 must pass: %+v", current)
	}
	// unknown release → unknown outcome, never silence
	unknown := auditEOLOS(context.Background(), check, "ubuntu 26.04")
	if len(unknown) != 1 || unknown[0].Outcome != "unknown" {
		t.Fatalf("untracked release must be unknown: %+v", unknown)
	}
}

func TestPHPBranchDetection(t *testing.T) {
	for _, tc := range []struct {
		pkg    string
		branch string
	}{
		{"php8.2", "8.2"}, {"php7.4-cli", "7.4"}, {"php8.1-fpm", "8.1"},
	} {
		match := phpBranch.FindStringSubmatch(tc.pkg)
		if match == nil || match[1] != tc.branch {
			t.Fatalf("phpBranch(%q) = %v", tc.pkg, match)
		}
	}
	if phpBranch.MatchString("phpmyadmin") {
		t.Fatal("phpmyadmin must not match a runtime branch")
	}
	if phpBranch.MatchString("php-common") {
		t.Fatal("php-common must not match a runtime branch")
	}
}

func TestReportShapeBounds(t *testing.T) {
	report := auditReport{
		ScanUUID: "test", Sequence: 1, GuideVersion: 1, Coverage: "complete",
		StartedAt: time.Now().Unix(), CompletedAt: time.Now().Unix(),
		Results: []auditResult{{CheckID: "x", Subject: "", Outcome: "pass", Coverage: "complete"}},
	}
	if report.ScanUUID == "" || report.Sequence < 1 {
		t.Fatal("report identity incomplete")
	}
}
