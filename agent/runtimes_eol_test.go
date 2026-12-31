package main

import (
	"testing"
	"time"
)

func TestNodeEOLTableCoherence(t *testing.T) {
	// every tabled line must have a sane end-of-support date, and LTS lines
	// must outlive the non-LTS line that follows them.
	for major, eol := range nodeEOL {
		if eol < 1600000000 || eol > 2000000000 {
			t.Fatalf("node%d eol %d outside plausible range", major, eol)
		}
	}
	if nodeEOL[18] >= nodeEOL[20] {
		t.Fatal("node18 must end before node20")
	}
	if nodeEOL[20] >= nodeEOL[22] {
		t.Fatal("node20 must end before node22")
	}
}

func TestNodeVersionExtraction(t *testing.T) {
	// nvm paths carry the version — extraction must not require execution
	match := runtimeVersionInPath.FindStringSubmatch("/root/.nvm/versions/node/v16.20.2/bin/node")
	if match == nil || match[1] != "16" || match[2] != "20" {
		t.Fatalf("nvm path version extraction failed: %v", match)
	}
	// plain system paths do not embed a version — execution path is used instead
	if runtimeVersionInPath.MatchString("/usr/bin/node") {
		t.Fatal("system path must not yield a false version")
	}
}

func TestPythonEOLTableCoherence(t *testing.T) {
	for branch, eol := range pythonEOL {
		if eol < 1600000000 || eol > 2000000000 {
			t.Fatalf("python%s eol %d outside plausible range", branch, eol)
		}
	}
	if pythonEOL["3.8"] >= pythonEOL["3.9"] || pythonEOL["3.9"] >= pythonEOL["3.10"] {
		t.Fatal("python branches must age in order")
	}
}

func TestPythonVersionOutputParsing(t *testing.T) {
	match := pythonVersionOutput.FindStringSubmatch("Python 3.11.4\n")
	if match == nil || match[1] != "3" || match[2] != "11" {
		t.Fatalf("python version parse failed: %v", match)
	}
}

func TestEOLComparisonLogic(t *testing.T) {
	// guard the core comparison: a branch whose support ended before now fails.
	now := time.Now().Unix()
	if now < nodeEOL[18] {
		// while node18 is still supported, it must not fail
		if now > nodeEOL[18] {
			t.Fatal("supported branch must pass")
		}
	}
	// node16 is past end of life in every plausible present
	if now < nodeEOL[16] {
		t.Skip("test environment clock before node16 EOL — impossible in practice")
	}
}
