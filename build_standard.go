//go:build !demo

package main

// buildIncomplete is nil in the standard build, which serves.
func buildIncomplete() error { return nil }
