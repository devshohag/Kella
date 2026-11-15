package detect

import (
	"bufio"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// WebSiteConfigStatus verifies the dedicated log against an on-disk virtual host
// in the active process's configuration tree.
func WebSiteConfigStatus(procRoot, server, site, log string) string {
	main, base := "/etc/nginx/nginx.conf", "/etc/nginx"
	if server == "apache" {
		main, base = "/etc/apache2/apache2.conf", "/etc/apache2"
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return fileStatus(err)
	}
	found, foundBase := "", ""
	for _, entry := range entries {
		if !entry.IsDir() || !isDigits(entry.Name()) {
			continue
		}
		dir := filepath.Join(procRoot, entry.Name())
		exe, err := os.Readlink(filepath.Join(dir, "exe"))
		if err != nil {
			continue
		}
		name := filepath.Base(exe)
		if (server == "nginx" && name != "nginx") || (server == "apache" && name != "apache2" && name != "httpd") {
			continue
		}
		args, err := readProcessArgs(filepath.Join(dir, "cmdline"))
		if err != nil {
			continue
		}
		for len(args) > 1 && args[len(args)-1] == "" {
			args = args[:len(args)-1]
		}
		if len(args) == 0 {
			continue
		}
		if server == "nginx" {
			title, master := strings.CutPrefix(args[0], "nginx: master process ")
			if !master {
				continue
			}
			title = strings.TrimSuffix(title, " -g daemon on; master_process on;")
			title = strings.TrimSuffix(title, " -g daemon off;")
			args = strings.Fields(title)
		}
		defaultMain, defaultBase := main, base
		if name == "httpd" {
			defaultMain, defaultBase = "/etc/httpd/conf/httpd.conf", "/etc/httpd"
		}
		path, root := webProcessConfig(args, server, defaultMain, defaultBase)
		if !strings.HasPrefix(filepath.Clean(path), "/etc/") || !strings.HasPrefix(filepath.Clean(root), "/etc/") {
			return "unsupported"
		}
		for _, namespace := range []string{"ns/mnt", "root"} {
			if status := sameFileStatus(filepath.Join(dir, namespace), filepath.Join(procRoot, "self", namespace)); status != "available" {
				return status
			}
		}
		if found != "" && (found != path || foundBase != root) {
			return "unsupported"
		}
		found, foundBase = path, root
	}
	if found == "" {
		return "unsupported"
	}
	return verifyWebConfig(server, found, foundBase, site, log)
}

func webProcessConfig(args []string, server, path, base string) (string, string) {
	defaultBase := base
	explicitPath := false
	configFlag, rootFlag := "-c", "-p"
	if server == "apache" {
		configFlag, rootFlag = "-f", "-d"
	}
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case configFlag, rootFlag:
			flag := args[i]
			i++
			if i == len(args) || !filepath.IsAbs(args[i]) {
				return "", ""
			}
			if flag == rootFlag {
				base = args[i]
			} else {
				path = args[i]
				explicitPath = true
			}
		case "-DFOREGROUND", "-k":
			if server != "apache" {
				return "", ""
			}
			if args[i] == "-k" {
				i++
				if i == len(args) || args[i] != "start" {
					return "", ""
				}
			}
		default:
			return "", ""
		}
	}
	if server == "nginx" {
		return path, filepath.Dir(path)
	}
	if !explicitPath && base != defaultBase {
		relative, err := filepath.Rel(defaultBase, path)
		if err != nil || !filepath.IsLocal(relative) {
			return "", ""
		}
		path = filepath.Join(base, relative)
	}
	return path, base
}

type webConfigFrame struct {
	block string
	tag   string
	names []string
	logs  []string
}

var errSharedWebLog = errors.New("site log is not dedicated")

func verifyWebConfig(server, main, base, site, log string) string {
	stack := []webConfigFrame{{}}
	matches, uses := 0, 0
	var total int64
	files := map[string]bool{}
	logInfo, _ := os.Stat(log)
	var read func(string) error
	handle := func(line string) error {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			return nil
		}
		for i := range fields {
			fields[i] = strings.Trim(fields[i], "\"'")
		}
		directive := strings.ToLower(fields[0])
		if (server == "nginx" && directive == "include") ||
			(server == "apache" && (directive == "include" || directive == "includeoptional")) {
			if len(fields) != 2 || strings.Contains(fields[1], "$") {
				return errors.New("unsupported include")
			}
			pattern := fields[1]
			if !filepath.IsAbs(pattern) {
				pattern = filepath.Join(base, pattern)
			}
			includes, err := filepath.Glob(pattern)
			optional := directive == "includeoptional" || server == "nginx" && strings.ContainsAny(pattern, "*?[")
			if err != nil || len(includes) == 0 && !optional {
				return errors.New("unresolved include")
			}
			for _, file := range includes {
				if err := read(file); err != nil {
					return err
				}
			}
			return nil
		}
		frame := &stack[len(stack)-1]
		switch directive {
		case "serverroot":
			if server == "apache" && (len(fields) != 2 || filepath.Clean(fields[1]) != filepath.Clean(base)) {
				return errors.New("unsupported apache server root")
			}
		case "logformat", "log_format":
			if (server == "nginx" && len(fields) > 1 && fields[1] == "combined") ||
				(server == "apache" && len(fields) > 2 && (fields[len(fields)-1] == "combined" || fields[len(fields)-1] == "common") &&
					(!strings.Contains(line, "%t") || !strings.Contains(line, "%r") || !strings.Contains(line, "%>s"))) {
				return errors.New("unsupported log format")
			}
		case "servername", "serveralias", "server_name":
			if frame.block == "site" {
				frame.names = append(frame.names, fields[1:]...)
			}
		case "customlog", "access_log", "transferlog", "globallog":
			if len(fields) > 1 && sameWebLog(fields[1], log, logInfo) {
				uses++
				format := ""
				if len(fields) == 3 {
					format = fields[2]
				}
				if fields[1] == log && frame.block == "site" && (format == "combined" || format == "common" ||
					(server == "nginx" && directive == "access_log" && len(fields) == 2)) {
					frame.logs = append(frame.logs, log)
				}
			}
		}
		return nil
	}
	closeFrame := func() error {
		if len(stack) == 1 {
			return errors.New("unexpected configuration delimiter")
		}
		frame := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if frame.block == "site" {
			for _, name := range frame.names {
				if strings.EqualFold(strings.TrimSuffix(name, "."), site) {
					if len(frame.names) != 1 || len(frame.logs) > 1 {
						return errSharedWebLog
					}
					if len(frame.logs) == 0 {
						return errors.New("virtual host has no supported dedicated log")
					}
					matches++
				}
			}
		}
		return nil
	}
	read = func(path string) error {
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			return err
		}
		if (!strings.HasPrefix(real, "/etc/") && !strings.HasPrefix(real, filepath.Clean(base)+"/")) ||
			files[real] || len(files) >= 128 {
			return errors.New("unsupported configuration tree")
		}
		files[real] = true
		file, status := openRegularProbeFile(real)
		if file == nil {
			if status == "permission-denied" {
				return os.ErrPermission
			}
			return errors.New("configuration is unavailable")
		}
		defer file.Close()
		const limit = 2 * 1024 * 1024
		reader := &io.LimitedReader{R: file, N: limit - total + 1}
		scanner := bufio.NewScanner(reader)
		startDepth := len(stack)
		var directive strings.Builder
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if server == "apache" {
				if strings.HasPrefix(line, "</") {
					tag := strings.TrimSpace(strings.TrimSuffix(line[2:], ">"))
					if !strings.HasSuffix(line, ">") || !strings.EqualFold(tag, stack[len(stack)-1].tag) {
						return errors.New("mismatched apache section")
					}
					if err := closeFrame(); err != nil {
						return err
					}
				} else if strings.HasPrefix(line, "<") {
					if !strings.HasSuffix(line, ">") {
						return errors.New("incomplete apache section")
					}
					tags := strings.Fields(line[1 : len(line)-1])
					if len(tags) == 0 {
						return errors.New("empty apache section")
					}
					block := ""
					if strings.EqualFold(tags[0], "VirtualHost") && len(stack) == 1 {
						block = "site"
					}
					stack = append(stack, webConfigFrame{block: block, tag: tags[0]})
				} else if err := handle(line); err != nil {
					return err
				}
				continue
			}
			if err := parseNginxConfigLine(line, &directive, &stack, handle, closeFrame); err != nil {
				return err
			}
		}
		total = limit + 1 - reader.N
		if scanner.Err() != nil || total > limit || len(stack) != startDepth || strings.TrimSpace(directive.String()) != "" {
			return errors.New("incomplete configuration")
		}
		return nil
	}
	if err := read(main); err != nil {
		if errors.Is(err, errSharedWebLog) {
			return "shared-log"
		}
		if errors.Is(err, os.ErrPermission) {
			return "permission-denied"
		}
		return "unsupported"
	}
	if uses > 1 || matches > 1 {
		return "shared-log"
	}
	if matches != 1 || uses != 1 {
		return "unsupported"
	}
	return readable(log)
}

func sameWebLog(configured, expected string, expectedInfo os.FileInfo) bool {
	if filepath.Clean(configured) == expected {
		return true
	}
	if expectedInfo == nil || !filepath.IsAbs(configured) {
		return false
	}
	reported, err := os.Stat(configured)
	return err == nil && os.SameFile(reported, expectedInfo)
}

func parseNginxConfigLine(line string, directive *strings.Builder, stack *[]webConfigFrame,
	handle func(string) error, closeFrame func() error) error {
	var quote rune
	escaped := false
	for _, char := range line {
		if escaped {
			directive.WriteRune(char)
			escaped = false
			continue
		}
		if char == '\\' {
			escaped = true
			directive.WriteRune(char)
			continue
		}
		if quote != 0 {
			directive.WriteRune(char)
			if char == quote {
				quote = 0
			}
			continue
		}
		switch char {
		case '"', '\'':
			quote = char
			directive.WriteRune(char)
		case '#':
			directive.WriteByte(' ')
			return nil
		case ';':
			line := directive.String()
			directive.Reset()
			if err := handle(line); err != nil {
				return err
			}
		case '{':
			name := strings.TrimSpace(directive.String())
			directive.Reset()
			block := name
			if name == "server" && (*stack)[len(*stack)-1].block == "http" {
				block = "site"
			}
			*stack = append(*stack, webConfigFrame{block: block})
		case '}':
			if strings.TrimSpace(directive.String()) != "" {
				return errors.New("unexpected content before nginx closing brace")
			}
			directive.Reset()
			if err := closeFrame(); err != nil {
				return err
			}
		default:
			directive.WriteRune(char)
		}
	}
	if quote != 0 || escaped {
		return errors.New("unsupported quoted nginx directive")
	}
	directive.WriteByte(' ')
	return nil
}
