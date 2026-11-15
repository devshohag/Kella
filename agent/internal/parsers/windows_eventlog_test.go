package parsers

import (
	"fmt"
	"os"
	"testing"

	"github.com/devshohag/kella/agent/internal/model"
)

func TestCapturedWindowsServiceRecord(t *testing.T) {
	raw, err := os.ReadFile("testdata/windows-service-7045.xml")
	if err != nil {
		t.Fatal(err)
	}
	record, err := ParseWindowsRecord(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	event := record.Event()
	if event == nil || event.Type != model.TypeWindowsActivity || event.Attrs["signal"] != "service-installed" ||
		event.Attrs["name"] != "KellaFixtureService" || len(event.Attrs) != 3 {
		t.Fatalf("unexpected service event: %+v", event)
	}
}

func TestWindowsEventProjection(t *testing.T) {
	const security = "Microsoft-Windows-Security-Auditing"
	const defender = "Microsoft-Windows-Windows Defender"
	for _, tc := range []struct {
		channel, provider string
		id                int
		data              string
		kind, status, ip  string
	}{
		{WindowsSecurityLog, security, 4625, `<Data Name="LogonType">10</Data><Data Name="IpAddress">::ffff:198.51.100.14</Data>`, model.TypeWindowsRdpFailed, "", "198.51.100.14"},
		{WindowsSecurityLog, security, 4624, `<Data Name="LogonType">10</Data><Data Name="IpAddress">-</Data>`, model.TypeWindowsRdpSucceeded, "", ""},
		{WindowsSecurityLog, security, 4625, `<Data Name="LogonType">3</Data>`, "", "", ""},
		{WindowsSecurityLog, security, 4720, `<Data Name="TargetUserName">fixture-user</Data>`, model.TypeWindowsActivity, "account-created", ""},
		{WindowsSecurityLog, security, 4732, `<Data Name="TargetSid">S-1-5-32-544</Data>`, model.TypeWindowsActivity, "local-admin-member-added", ""},
		{WindowsSecurityLog, security, 4732, `<Data Name="TargetSid">S-1-5-32-545</Data>`, "", "", ""},
		{WindowsSecurityLog, security, 4688, `<Data Name="MandatoryLabel">S-1-16-12288</Data><Data Name="NewProcessName">C:\Users\Fixture\AppData\Local\Temp\sample.exe</Data><Data Name="CommandLine">private data</Data>`, model.TypeWindowsActivity, "elevated-user-writable-process", ""},
		{WindowsSystemLog, "Service Control Manager", 7045, `<Data Name="ServiceName">Fixture</Data><Data Name="ImagePath">C:\Program Files\Fixture\service.exe</Data>`, model.TypeWindowsActivity, "service-installed", ""},
		{WindowsDefenderLog, defender, 1116, `<Data Name="Threat ID">123</Data><Data Name="Path">private data</Data>`, model.TypeWindowsMalware, "detected", ""},
		{WindowsDefenderLog, defender, 1117, `<Data Name="Action ID">2</Data>`, model.TypeWindowsMalware, "quarantined", ""},
		{WindowsDefenderLog, defender, 1009, ``, model.TypeWindowsMalware, "restored", ""},
		{WindowsDefenderLog, defender, 1010, ``, model.TypeWindowsMalware, "restore-failed", ""},
		{WindowsDefenderLog, "unrelated provider", 1116, ``, "", "", ""},
	} {
		raw := fmt.Sprintf(`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="%s"/><EventID>%d</EventID><Channel>%s</Channel><EventRecordID>249</EventRecordID><TimeCreated SystemTime="2026-10-01T04:05:06.1234567Z"/></System><EventData>%s</EventData></Event>`, tc.provider, tc.id, tc.channel, tc.data)
		record, err := ParseWindowsRecord(raw)
		if err != nil {
			t.Fatal(err)
		}
		event := record.Event()
		if tc.kind == "" {
			if event != nil {
				t.Fatalf("event %d should be ignored: %+v", tc.id, event)
			}
			continue
		}
		if event == nil || event.Type != tc.kind || event.SourceIP != tc.ip || len(event.ID) != 64 ||
			event.ID != record.Event().ID || event.Attrs["signal"]+event.Attrs["status"] != tc.status {
			t.Fatalf("unexpected event %d: %+v", tc.id, event)
		}
		for _, value := range event.Attrs {
			if value == "private data" {
				t.Fatal("raw event data leaked")
			}
		}
	}
}
