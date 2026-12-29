//go:build !linux

package main

func inspectConfigFile(_, _ string) string { return "unknown" }
