//go:build !linux

package detect

func senderCapability(string, bool, bool) string { return "unsupported" }
