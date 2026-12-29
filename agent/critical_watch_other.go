//go:build !linux

package main

import "context"

func startCriticalWatch(_ context.Context, _, _ bool, _ string, _ func() profile) *criticalState {
	return nil
}
