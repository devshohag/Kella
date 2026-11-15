package parsers

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/devshohag/kella/agent/internal/model"
)

const WindowsSecurityLog = "Security"
const WindowsSystemLog = "System"
const WindowsDefenderLog = "Microsoft-Windows-Windows Defender/Operational"

type WindowsRecord struct {
	System struct {
		ID       int    `xml:"EventID"`
		Record   uint64 `xml:"EventRecordID"`
		Channel  string `xml:"Channel"`
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		Created struct {
			SystemTime time.Time `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	Data []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"EventData>Data"`
}

var windowsIdentity = regexp.MustCompile(`^[A-Za-z0-9_.$ @-]{1,128}$`)
var defenderThreatID = regexp.MustCompile(`^[0-9]{1,20}$`)

func ParseWindowsRecord(data string) (WindowsRecord, error) {
	var record WindowsRecord
	if err := xml.Unmarshal([]byte(data), &record); err != nil {
		return record, err
	}
	if record.System.Record == 0 || record.System.Created.SystemTime.IsZero() {
		return record, fmt.Errorf("missing Windows log record identity")
	}
	return record, nil
}

func (r WindowsRecord) Event() *model.Event {
	data := make(map[string]string)
	for _, field := range r.Data {
		data[field.Name] = strings.TrimSpace(field.Value)
	}
	key := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s", r.System.Channel, r.System.Record, r.System.Created.SystemTime.UTC().Format(time.RFC3339Nano))))
	event := &model.Event{ID: hex.EncodeToString(key[:]), Ts: r.System.Created.SystemTime.UTC(), Module: "server",
		Severity: "info", Attrs: map[string]string{"eventId": fmt.Sprint(r.System.ID)}}
	switch {
	case r.System.Channel == WindowsSecurityLog && r.System.Provider.Name == "Microsoft-Windows-Security-Auditing":
		if !projectWindowsSecurity(r.System.ID, data, event) {
			return nil
		}
	case r.System.Channel == WindowsSystemLog && r.System.Provider.Name == "Service Control Manager" && r.System.ID == 7045:
		event.Type = model.TypeWindowsActivity
		event.Attrs["signal"] = "service-installed"
		if windowsIdentity.MatchString(data["ServiceName"]) {
			event.Attrs["name"] = data["ServiceName"]
		}
		if userWritableWindowsPath(data["ImagePath"]) {
			event.Attrs["signal"] = "service-user-writable-path"
		}
	case r.System.Channel == WindowsDefenderLog && r.System.Provider.Name == "Microsoft-Windows-Windows Defender":
		if !projectDefender(r.System.ID, data, event) {
			return nil
		}
	default:
		return nil
	}
	return event
}

func projectWindowsSecurity(id int, data map[string]string, event *model.Event) bool {
	if id == 4624 || id == 4625 {
		if data["LogonType"] != "10" {
			return false
		}
		event.Type = model.TypeWindowsRdpSucceeded
		if id == 4625 {
			event.Type = model.TypeWindowsRdpFailed
		}
		if addr, err := netip.ParseAddr(data["IpAddress"]); err == nil && addr.Zone() == "" && addr.IsGlobalUnicast() {
			event.SourceIP = addr.Unmap().String()
		}
		if user := data["TargetUserName"]; user != "-" && windowsIdentity.MatchString(user) {
			event.Attrs["name"] = user
		}
		return true
	}
	event.Type = model.TypeWindowsActivity
	switch id {
	case 4720:
		event.Attrs["signal"] = "account-created"
		if windowsIdentity.MatchString(data["TargetUserName"]) {
			event.Attrs["name"] = data["TargetUserName"]
		}
	case 4732:
		if data["TargetSid"] != "S-1-5-32-544" {
			return false
		}
		event.Attrs["signal"] = "local-admin-member-added"
	case 4688:
		if data["MandatoryLabel"] != "S-1-16-12288" || !userWritableWindowsPath(data["NewProcessName"]) {
			return false
		}
		event.Attrs["signal"] = "elevated-user-writable-process"
	default:
		return false
	}
	return true
}

func userWritableWindowsPath(value string) bool {
	value = strings.ToLower(strings.TrimLeft(value, `" `))
	if len(value) < 3 || value[1:3] != `:\` {
		return false
	}
	path := value[2:]
	return strings.HasPrefix(path, `\users\`) || strings.HasPrefix(path, `\windows\temp\`)
}

func projectDefender(id int, data map[string]string, event *model.Event) bool {
	event.Type = model.TypeWindowsMalware
	if value := data["Threat ID"]; defenderThreatID.MatchString(value) {
		event.Attrs["threatId"] = value
	}
	switch id {
	case 1116:
		event.Attrs["status"] = "detected"
	case 1117:
		event.Attrs["status"] = "action-completed"
		if data["Action ID"] == "2" || strings.EqualFold(data["Action Name"], "Quarantine") {
			event.Attrs["status"] = "quarantined"
		}
	case 1118, 1119:
		event.Attrs["status"] = "action-failed"
	case 1009:
		event.Attrs["status"] = "restored"
	case 1010:
		event.Attrs["status"] = "restore-failed"
	default:
		return false
	}
	return true
}
