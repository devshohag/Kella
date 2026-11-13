//go:build !linux

package detect

func readableConfig(string) string { return "unsupported" }
