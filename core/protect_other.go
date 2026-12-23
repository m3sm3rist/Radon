//go:build !android

package main

func protectedProbeSockets(string) probeSocketControl { return nil }
