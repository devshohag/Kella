package agent

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/devshohag/kella/agent/internal/model"
	"github.com/devshohag/kella/agent/internal/storage"
)

func readCredentials(path string) (model.EnrollResponse, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return model.EnrollResponse{}, err
	}
	parts := strings.Fields(string(data))
	if len(parts) < 2 || len(parts) > 3 {
		return model.EnrollResponse{}, errors.New("invalid agent credential file")
	}
	credentials := model.EnrollResponse{ServerID: parts[0], AgentToken: parts[1]}
	if len(parts) == 3 {
		credentials.CommandPublicKey = parts[2]
	}
	return credentials, nil
}

// ReplaceCredentials imports an authenticated rotation response into an existing enrollment.
func ReplaceCredentials(path, configuredKey string, input io.Reader) error {
	current, err := readCredentials(path)
	if err != nil {
		return fmt.Errorf("read existing credentials: %w", err)
	}
	const limit = 4096
	payload, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil {
		return fmt.Errorf("read rotation response: %w", err)
	}
	var replacement model.EnrollResponse
	if len(payload) > limit || json.Unmarshal(payload, &replacement) != nil {
		return errors.New("invalid rotation response")
	}
	if !strings.EqualFold(replacement.ServerID, current.ServerID) {
		return errors.New("rotation response targets a different server")
	}
	encodedToken, ok := strings.CutPrefix(replacement.AgentToken, "kat_")
	token, err := base64.RawURLEncoding.DecodeString(encodedToken)
	if !ok || err != nil || len(token) != 32 || base64.RawURLEncoding.EncodeToString(token) != encodedToken {
		return errors.New("invalid replacement agent token")
	}
	pinnedKey := current.CommandPublicKey
	if pinnedKey == "" {
		pinnedKey = configuredKey
	}
	key, err := base64.StdEncoding.DecodeString(replacement.CommandPublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return errors.New("invalid command signing public key")
	}
	if pinnedKey != "" && replacement.CommandPublicKey != pinnedKey {
		return errors.New("rotation response changes the pinned command signing key")
	}
	replacement.ServerID = current.ServerID
	return saveCredentials(path, replacement)
}

func saveCredentials(path string, credentials model.EnrollResponse) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create credential directory: %w", err)
	}
	file, err := os.CreateTemp(dir, ".kella-token-*")
	if err != nil {
		return fmt.Errorf("create temporary credential file: %w", err)
	}
	defer os.Remove(file.Name())
	parts := []string{credentials.ServerID, credentials.AgentToken}
	if credentials.CommandPublicKey != "" {
		parts = append(parts, credentials.CommandPublicKey)
	}
	if _, err := file.WriteString(strings.Join(parts, " ")); err != nil {
		file.Close()
		return fmt.Errorf("write credentials: %w", err)
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return fmt.Errorf("sync credentials: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close credential file: %w", err)
	}
	if err := storage.Move(file.Name(), path, true); err != nil {
		return fmt.Errorf("replace credential file: %w", err)
	}
	return nil
}
