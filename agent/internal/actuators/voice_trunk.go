package actuators

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/devshohag/kella/agent/internal/config"
)

func (r *Runner) changeVoiceTrunk(ctx context.Context, params map[string]string, restore bool) (string, error) {
	trunk, token := params["trunk"], params["controlId"]
	if len(params) != 2 || !config.VoiceTrunkPattern.MatchString(trunk) || !r.VoiceTrunks[trunk] ||
		!commandIDPattern.MatchString(token) {
		return "", errors.New("trunk control is not enabled for this exact trunk")
	}
	if r.DryRun {
		return "", errors.New("dry run: trunk state unchanged")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	r.mu.Lock()
	defer r.mu.Unlock()
	run := func(command string) (string, error) {
		return r.run(ctx, "/usr/sbin/asterisk", "-rx", command)
	}
	familyKey := "kella_trunks " + trunk
	if !restore {
		dialplan, err := run("dialplan show s@kella-guard-" + trunk)
		guard := "GotoIf($[${DB_EXISTS(kella_trunks/" + trunk + ")} = 1]?blocked)"
		if err != nil || !strings.Contains(dialplan, guard) || !strings.Contains(dialplan, "Return()") ||
			!strings.Contains(dialplan, "[blocked]") || !strings.Contains(dialplan, "Hangup(21)") {
			return "", errors.New("Asterisk did not expose the configured trunk guard")
		}
	}
	read := func() (string, error) {
		output, err := run("database get " + familyKey)
		if err != nil {
			return "", errors.New("cannot read Asterisk trunk guard state")
		}
		var state []string
		for _, line := range strings.Split(output, "\n") {
			line = strings.TrimSpace(line)
			if line == "Database entry not found." || strings.HasPrefix(line, "Value: ") {
				state = append(state, line)
			}
		}
		if len(state) != 1 {
			return "", errors.New("Asterisk trunk guard state is unrecognized")
		}
		if state[0] == "Database entry not found." {
			return "", nil
		}
		if value, ok := strings.CutPrefix(state[0], "Value: "); ok && commandIDPattern.MatchString(value) {
			return value, nil
		}
		return "", errors.New("Asterisk trunk guard state is unrecognized")
	}
	current, err := read()
	if err != nil {
		return "", err
	}
	desired := token
	command := "database put " + familyKey + " " + token
	result := "outbound trunk calls restricted"
	if restore {
		desired, command, result = "", "database del "+familyKey, "outbound trunk calls restored"
	}
	if current == desired {
		return result, nil
	}
	if (restore && current != token) || (!restore && current != "") {
		return "", errors.New("trunk control changed since the approved operation")
	}
	if _, err := run(command); err != nil {
		return "", errors.New("Asterisk trunk control command failed")
	}
	if state, err := read(); err != nil || state != desired {
		return "", errors.New("Asterisk trunk control result could not be verified")
	}
	return result, nil
}
