package actuators

import (
	"context"
	"strings"
	"testing"
)

func TestVoiceRestrictionRestoresOnlyTheOriginalTrunkAndToken(t *testing.T) {
	runner, _ := newTestRunner(t, false, "")
	runner.VoiceTrunks = map[string]bool{"sample": true}
	state := ""
	const token = "00000000-0000-4000-8000-000000000001"
	params := map[string]string{"trunk": "sample", "controlId": token}
	runner.Exec = func(_ context.Context, _ string, args ...string) (string, error) {
		switch {
		case args[1] == "dialplan show s@kella-guard-sample":
			return "GotoIf($[${DB_EXISTS(kella_trunks/sample)} = 1]?blocked)\nReturn()\n[blocked] Hangup(21)", nil
		case args[1] == "database get kella_trunks sample":
			if state == "" {
				return "Database entry not found.\n", nil
			}
			return "Value: " + state, nil
		case strings.HasPrefix(args[1], "database put kella_trunks sample "):
			state = strings.TrimPrefix(args[1], "database put kella_trunks sample ")
		case args[1] == "database del kella_trunks sample":
			state = ""
		default:
			t.Fatalf("unscoped command: %v", args)
		}
		return "", nil
	}
	if _, err := runner.changeVoiceTrunk(context.Background(), params, false); err != nil || state != token {
		t.Fatalf("restriction failed: %v", err)
	}
	state = "00000000-0000-4000-8000-000000000002"
	if _, err := runner.changeVoiceTrunk(context.Background(), params, true); err == nil {
		t.Fatal("restore removed a different restriction")
	}
	state = token
	if _, err := runner.changeVoiceTrunk(context.Background(), params, true); err != nil || state != "" {
		t.Fatalf("restore failed: %v", err)
	}
}
