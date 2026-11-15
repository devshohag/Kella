package actuators

import (
	"context"
	"strings"
	"testing"
)

func TestSiteCPURequiresDedicatedServiceAndRestoresOnlyOwnQuota(t *testing.T) {
	r, _ := newTestRunner(t, false, "")
	const site = "shop.example.test"
	const unit = "kella-site-shop.example.test.service"
	r.SiteCPUUnits = map[string]string{site: unit}
	var commands []string
	quota := "infinity"
	fragment := "/lib/systemd/system/php-fpm.service"
	r.Exec = func(_ context.Context, _ string, args ...string) (string, error) {
		if args[1] == "show" {
			return "LoadState=loaded\nActiveState=active\nFragmentPath=" + fragment + "\nCPUQuotaPerSecUSec=" + quota, nil
		}
		commands = append(commands, strings.Join(args, " "))
		switch args[len(args)-1] {
		case "CPUQuota=75%":
			quota = "750ms"
		case "CPUQuota=":
			quota = "infinity"
		}
		return "", nil
	}
	params := map[string]string{"site": site, "pct": "75"}
	if _, err := r.setSiteCPU(context.Background(), params, false); err == nil {
		t.Fatal("shared PHP service accepted")
	}
	fragment = "/etc/systemd/system/" + unit
	if _, err := r.setSiteCPU(context.Background(), params, false); err != nil {
		t.Fatal(err)
	}
	quota = "500ms"
	if _, err := r.setSiteCPU(context.Background(), params, true); err == nil {
		t.Fatal("changed quota was accepted for restoration")
	}
	quota = "750ms"
	if _, err := r.setSiteCPU(context.Background(), params, true); err != nil {
		t.Fatal(err)
	}
	if len(commands) != 2 || !strings.HasSuffix(commands[0], unit+" CPUQuota=75%") ||
		!strings.HasSuffix(commands[1], unit+" CPUQuota=") {
		t.Fatalf("unexpected systemd mutations: %v", commands)
	}
}
