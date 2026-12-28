package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestQuarantineAndRestore(t *testing.T) {
	root := t.TempDir()
	web := filepath.Join(root, "www")
	state := filepath.Join(root, "quarantine")
	const marker = "<?php echo 'hash quarantine fixture';"
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(marker)))
	original := testWebFile(t, web, "site/sample.php", marker)
	fixture := ""
	new(scanCursor).scan(context.Background(), []string{web}, state, func() profile {
		return profile{mode: "monitor", malware: "quarantine", wafUntil: time.Now().Add(time.Minute), malwareHashes: map[string]struct{}{hash: {}}}
	}, func(item fileFinding) bool {
		if !item.Quarantined || item.Signature != sharedHashSignature {
			t.Fatal("quarantine failed")
		}
		fixture = item.Hash
		return true
	})
	if fixture == "" {
		t.Fatal("no quarantine finding")
	}
	if _, err := os.Stat(original); !os.IsNotExist(err) {
		t.Fatal("original must not remain in the web root")
	}
	target := filepath.Join(state, fixture+".quar")
	if info, err := os.Stat(target); err != nil || info.Mode().Perm() != 0 {
		t.Fatal("quarantine permissions are not 0000", err)
	}
	if _, err := os.Stat(filepath.Join(state, fixture+".json")); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		t.Skip("restore mode-0000 content requires root; quarantine verified")
	}
	testWebFile(t, web, "site/sample.php", "replacement")
	if restoreFile(state, fixture) == nil {
		t.Fatal("must never overwrite a replacement")
	}
	if data, err := os.ReadFile(original); err != nil || string(data) != "replacement" {
		t.Fatal("replacement changed during restore", err)
	}
	if err := os.Remove(original); err != nil {
		t.Fatal(err)
	}
	if err := restoreFile(state, fixture); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(original); err != nil || string(data) != marker {
		t.Fatal("restore did not reproduce original content", err)
	}
}

func TestQuarantineIdenticalCopies(t *testing.T) {
	root := t.TempDir()
	web, state := filepath.Join(root, "www"), filepath.Join(root, "quarantine")
	const marker = "<?php eval(base64_decode("
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(marker)))
	for _, name := range []string{"a/x.php", "b/x.php", "a/x.php"} {
		file := testWebFile(t, web, name, marker)
		new(scanCursor).scan(context.Background(), []string{web}, state, func() profile {
			return profile{mode: "monitor", malware: "quarantine", wafUntil: time.Now().Add(time.Minute)}
		}, func(item fileFinding) bool {
			if !item.Quarantined {
				t.Fatalf("%s was not quarantined", item.Path)
			}
			return true
		})
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Fatalf("%s remains in the web root", name)
		}
	}
	for _, entry := range []string{hash, hash + ".1", hash + ".2"} {
		if _, err := os.Stat(filepath.Join(state, entry+".quar")); err != nil {
			t.Fatal(err)
		}
	}
	if os.Geteuid() == 0 {
		if err := restoreFile(state, hash+".1"); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(web, "b/x.php")); err != nil {
			t.Fatal(err)
		}
	}
}
