package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestConfigFileMetadataOnly(t *testing.T) {
	root := t.TempDir()
	if got := inspectConfigFile(root, ".vscode/sftp.json"); got != "absent" {
		t.Fatalf("missing nested path: %s", got)
	}
	if got := inspectConfigFile(filepath.Join(root, "missing"), ".env"); got != "unknown" {
		t.Fatalf("missing root: %s", got)
	}
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("fixture"), 0); err != nil {
		t.Fatal(err)
	}
	if got := inspectConfigFile(root, ".env"); got != "present" {
		t.Fatalf("metadata check: %s", got)
	}
	if err := os.Symlink(".env", filepath.Join(root, "sftp-config.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, filepath.Join(root, ".vscode")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "auth.json"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, sample := range [][2]string{{root, "sftp-config.json"}, {root, ".vscode/sftp.json"}, {root, "auth.json"},
		{filepath.Join(root, "alias"), ".env"}, {root, "../.env"}, {root, "alias/.env"}} {
		if got := inspectConfigFile(sample[0], sample[1]); got != "unknown" {
			t.Errorf("unsafe check %q returned %q", sample, got)
		}
	}
}
