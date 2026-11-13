package agent

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/devshohag/kella/agent/internal/model"
)

func TestReplaceCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	current := model.EnrollResponse{ServerID: "server-id", AgentToken: "previous", CommandPublicKey: key}
	if err := saveCredentials(path, current); err != nil {
		t.Fatal(err)
	}
	replacement := current
	replacement.AgentToken = "kat_" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	importResponse := func(response model.EnrollResponse) error {
		data, err := json.Marshal(response)
		if err != nil {
			t.Fatal(err)
		}
		return ReplaceCredentials(path, "", strings.NewReader(string(data)))
	}
	for _, invalid := range []model.EnrollResponse{
		{ServerID: "other-server", AgentToken: replacement.AgentToken, CommandPublicKey: key},
		{ServerID: current.ServerID, AgentToken: "invalid", CommandPublicKey: key},
		{ServerID: current.ServerID, AgentToken: replacement.AgentToken, CommandPublicKey: base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))},
	} {
		if err := importResponse(invalid); err == nil {
			t.Fatal("accepted invalid rotation response")
		}
		if saved, err := readCredentials(path); err != nil || saved != current {
			t.Fatal("rejected response modified credentials")
		}
	}
	if err := importResponse(replacement); err != nil {
		t.Fatal(err)
	}
	if saved, err := readCredentials(path); err != nil || saved != replacement {
		t.Fatal("replacement was not saved")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("credential permissions = %o", info.Mode().Perm())
	}
}
