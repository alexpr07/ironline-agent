package main

import (
	"context"
	"reflect"
	"testing"
)

func TestNativeSecurityPackageParsing(t *testing.T) {
	if osName, manager := distro("ID=ubuntu\nVERSION_ID=\"24.04\"\nID_LIKE=debian\n"); osName != "ubuntu 24.04" || manager != "apt" {
		t.Fatalf("unexpected distro %s %s", osName, manager)
	}
	if osName, manager := distro("ID=rocky\nVERSION_ID=\"9.4\"\nID_LIKE=\"rhel fedora\"\n"); osName != "rocky 9.4" || manager != "dnf" {
		t.Fatalf("unexpected distro %s %s", osName, manager)
	}
	for _, test := range []struct {
		manager, output string
		names           []string
	}{
		{"apt", "Inst openssl [1] (2 Ubuntu:24.04/noble-security [amd64])\nInst curl [1] (2 Ubuntu:24.04/noble-updates [amd64])\nInst openssl [1] (2 Ubuntu:24.04/noble-security [amd64])\nInst libssl3 (3 Debian:bookworm-security [amd64])\n", []string{"openssl", "libssl3"}},
		{"dnf", "Last metadata expiration check: 0:00:00 ago\nkernel.x86_64 6.1-1 security\nphp-cli.aarch64 8.2-2 baseos\n", []string{"kernel", "php-cli"}},
	} {
		n, packages := packageUpdates([]byte(test.output), test.manager)
		if n != len(test.names) || !reflect.DeepEqual(packages, test.names) {
			t.Fatalf("%s: %d %v", test.manager, n, packages)
		}
	}
	if updates, _ := checkUpdates(context.Background(), "unsupported"); updates != nil {
		t.Fatal("unsupported distro must not present a clean result")
	}
}

func TestWordPressPosture(t *testing.T) {
	root := t.TempDir()
	testWebFile(t, root, "wp-a/wp-includes/version.php", "<?php\n$wp_version = '6.8.12';\n")
	testWebFile(t, root, "wp-b/wp-includes/version.php", "<?php\n$wp_version = '6.10.1';\n")
	testWebFile(t, root, "vendor/wp-includes/version.php", "<?php\n$wp_version = '4.0';\n")
	testWebFile(t, root, "not-wp/version.php", "<?php\n$wp_version = '5.3';\n")
	got := checkCMS(context.Background(), []string{root})
	if !reflect.DeepEqual(got, []cmsFinding{{"WordPress", "6.8.12", wordpressFloor}}) ||
		versionBelow("6.9.0", wordpressFloor) || versionBelow("6.10", wordpressFloor) {
		t.Fatalf("unexpected findings: %+v", got)
	}
}
