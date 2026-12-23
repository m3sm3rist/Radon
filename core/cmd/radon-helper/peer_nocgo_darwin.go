//go:build darwin && !cgo

package main

// Fail closed in cross-compiled builds without the macOS Security framework.
// The real app build always enables cgo for the helper.
func peerHasHash(_, _ int, _ string) bool { return false }
