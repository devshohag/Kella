//go:build !linux

package detect

import "os"

func openProbeFile(path string) (*os.File, error) { return os.Open(path) }
