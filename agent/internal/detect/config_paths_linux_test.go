package detect

import (
	"os"
	"path/filepath"
	"testing"
)

func TestActiveConfigStatus(t *testing.T) {
	root := t.TempDir()
	config := filepath.Join(root, "custom dovecot.conf")
	write := func(path, contents string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(config, "local-only")
	write(filepath.Join(root, "self/ns/mnt"), "")
	write(filepath.Join(root, "self/root"), "")
	addProcess := func(pid, path string) {
		t.Helper()
		write(filepath.Join(root, pid, "comm"), "dovecot\n")
		write(filepath.Join(root, pid, "cmdline"), "/usr/sbin/dovecot\x00-c\x00"+path+"\x00")
		if err := os.MkdirAll(filepath.Join(root, pid, "ns"), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, entry := range []string{"ns/mnt", "root"} {
			if err := os.Link(filepath.Join(root, "self", entry), filepath.Join(root, pid, entry)); err != nil {
				t.Fatal(err)
			}
		}
	}
	addProcess("10", config)
	facts := map[string]string{}
	key := "service.dovecot.active_config_file"
	activeConfigStatus(root, facts, []string{"dovecot"})
	if len(facts) != 1 || facts[key] != "enabled" {
		t.Fatalf("unexpected facts: %v", facts)
	}
	addProcess("20", filepath.Join(root, "other.conf"))
	activeConfigStatus(root, facts, []string{"dovecot"})
	if facts[key] != "degraded" {
		t.Fatalf("conflicting paths reported as %q", facts[key])
	}
}

func TestExplicitConfigPath(t *testing.T) {
	for _, tc := range []struct {
		service string
		args    []string
		want    string
	}{
		{"nginx", []string{"nginx", "-c", "conf/custom file.conf", "-p", "/srv/nginx"}, "/srv/nginx/conf/custom file.conf"},
		{"nginx", []string{"nginx", "-p/srv/nginx/", "-cconf/../nginx.conf"}, "/srv/nginx/conf/../nginx.conf"},
		{"nginx", []string{"nginx", "-p", "relative", "-c", "nginx.conf"}, ""},
		{"nginx", []string{"nginx", "-c", "nginx.conf"}, ""},
		{"nginx", []string{"nginx", "-g", "-c", "-p", "/srv/nginx"}, ""},
		{"nginx", []string{"nginx", "-c", "/etc/nginx/nginx.conf", "-p"}, ""},
		{"nginx", []string{"nginx: master process /usr/sbin/nginx -c /etc/nginx.conf"}, "/etc/nginx.conf"},
		{"nginx", []string{"nginx: master process nginx -p /srv/nginx -cconf/site.conf"}, "/srv/nginx/conf/site.conf"},
		{"nginx", []string{"nginx: master process nginx -c /srv/custom file.conf"}, ""},
		{"nginx", []string{"nginx: master process nginx -g daemon on; -c /etc/nginx.conf"}, ""},
		{"nginx", []string{"nginx: master process nginx -c /first -c /second"}, ""},
		{"nginx", []string{"nginx: worker process"}, ""},
		{"dovecot", []string{"dovecot", "-p", "-c", "/etc/mail/dovecot.conf"}, "/etc/mail/dovecot.conf"},
		{"dovecot", []string{"dovecot", "-c", "dovecot.conf"}, ""},
	} {
		if got := explicitConfigPath(tc.service, tc.args); got != tc.want {
			t.Errorf("explicitConfigPath(%q, %q) = %q, want %q", tc.service, tc.args, got, tc.want)
		}
	}
}

func TestPostfixActiveConfig(t *testing.T) {
	root := t.TempDir()
	config := filepath.Join(root, "secondary config")
	write := func(path, contents string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "self/ns/mnt"), "")
	write(filepath.Join(root, "self/root"), "")
	write(filepath.Join(config, "main.cf"), "")
	write(filepath.Join(config, "master.cf"), "")
	addMaster := func(pid, executable, arguments, environment string) {
		t.Helper()
		dir := filepath.Join(root, pid)
		write(filepath.Join(dir, "comm"), "master\n")
		write(filepath.Join(dir, "cmdline"), executable+"\x00"+arguments)
		write(filepath.Join(dir, "environ"), environment)
		if err := os.Symlink(executable, filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "ns"), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, entry := range []string{"ns/mnt", "root"} {
			if err := os.Link(filepath.Join(root, "self", entry), filepath.Join(dir, entry)); err != nil {
				t.Fatal(err)
			}
		}
	}
	addMaster("10", "/usr/lib/postfix/sbin/master", "-w\x00", "OTHER=local-only\x00MAIL_CONFIG="+config+"\x00")
	addMaster("20", "/opt/unrelated/master", "", "MAIL_CONFIG=/unrelated\x00")
	detected, _ := Run(root)
	facts := map[string]string{}
	key := "service.postfix.active_config_file"
	activeConfigStatus(root, facts, detected)
	if len(facts) != 1 || facts[key] != "enabled" {
		t.Fatalf("unexpected facts: %v", facts)
	}
	write(filepath.Join(root, "10", "cmdline"), "master\x00-wc\x00"+config+"\x00")
	write(filepath.Join(root, "10", "environ"), "MAIL_CONFIG=/another-instance\x00")
	activeConfigStatus(root, facts, detected)
	if facts[key] != "enabled" {
		t.Fatalf("explicit config should override the environment, got %q", facts[key])
	}
	addMaster("30", "/usr/libexec/postfix/master", "-c/another-instance\x00", "")
	activeConfigStatus(root, facts, detected)
	if facts[key] != "degraded" {
		t.Fatalf("conflicting instances reported as %q", facts[key])
	}
}

func TestPostfixConfigArg(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
		bad  bool
	}{
		{"no override", []string{"master", "-w"}, "", false},
		{"last override wins", []string{"master", "-c", "/first", "-c/second"}, "/second", false},
		{"option consumes value", []string{"master", "-e", "-c/ignored"}, "", false},
		{"relative override", []string{"master", "-c", "relative"}, "", true},
		{"empty override", []string{"master", "-c", ""}, "", true},
		{"missing value", []string{"master", "-c"}, "", true},
		{"rewritten title", []string{"master -c /custom"}, "", true},
		{"unknown option", []string{"master", "-X"}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := postfixConfigArg(tc.args)
			if got != tc.want || (err != nil) != tc.bad {
				t.Fatalf("postfixConfigArg = %q, %v, want %q, error=%v", got, err, tc.want, tc.bad)
			}
		})
	}
}
