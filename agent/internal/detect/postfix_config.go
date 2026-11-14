package detect

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func isPostfixMaster(processDir string) bool {
	exe, err := os.Readlink(filepath.Join(processDir, "exe"))
	if err != nil || filepath.Base(exe) != "master" {
		return false
	}
	for _, component := range strings.Split(exe, "/") {
		if component == "postfix" {
			return true
		}
	}
	return false
}

func postfixConfigDir(processDir string) (string, error) {
	file, err := os.Open(filepath.Join(processDir, "environ"))
	if err != nil {
		return "", err
	}
	defer file.Close()
	const limit = 64 * 1024
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return "", err
	}
	if len(data) > limit || (len(data) > 0 && data[len(data)-1] != 0) {
		return "", errors.New("incomplete Postfix process environment")
	}
	var directory string
	found := false
	for len(data) > 0 {
		entry, rest, _ := bytes.Cut(data, []byte{0})
		if raw, ok := bytes.CutPrefix(entry, []byte("MAIL_CONFIG=")); ok {
			value := string(raw)
			if found || !filepath.IsAbs(value) {
				return "", errors.New("ambiguous Postfix config directory")
			}
			directory, found = value, true
		}
		data = rest
	}
	return directory, nil
}
