package detect

import (
	"os"
	"syscall"
)

func readableConfig(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return fileStatus(err)
	}
	if !info.Mode().IsRegular() {
		return "unsupported"
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fileStatus(err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return fileStatus(err)
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return "degraded"
	}
	return "enabled"
}
