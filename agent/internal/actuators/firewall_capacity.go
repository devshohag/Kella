package actuators

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

func (r *Runner) firewallBlockCount(ctx context.Context) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var total int
	for _, name := range []string{"kella_block", "kella_block6"} {
		output, err := r.Exec(ctx, "nft", "-j", "list", "set", "inet", "kella", name)
		if err != nil {
			return 0, fmt.Errorf("inspect firewall set %s: %w", name, err)
		}
		count, err := firewallSetCount(output, name)
		if err != nil {
			return 0, err
		}
		total += count
	}
	return total, nil
}

func firewallSetCount(output, name string) (int, error) {
	var data struct {
		Objects []struct {
			Set *struct {
				Family   string
				Table    string
				Name     string
				Elements json.RawMessage `json:"elem"`
			}
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(output), &data); err != nil {
		return 0, fmt.Errorf("decode firewall set %s: %w", name, err)
	}
	for _, object := range data.Objects {
		if set := object.Set; set != nil && set.Family == "inet" && set.Table == "kella" && set.Name == name {
			if len(set.Elements) == 0 {
				return 0, nil
			}
			var elements []json.RawMessage
			if set.Elements[0] == '[' {
				if err := json.Unmarshal(set.Elements, &elements); err != nil {
					return 0, fmt.Errorf("decode firewall set %s elements: %w", name, err)
				}
				return len(elements), nil
			}
			var single string
			if set.Elements[0] == '"' && json.Unmarshal(set.Elements, &single) == nil {
				return 1, nil
			}
			var wrapped struct {
				Element *struct {
					Value string `json:"val"`
				} `json:"elem"`
			}
			if json.Unmarshal(set.Elements, &wrapped) == nil && wrapped.Element != nil && wrapped.Element.Value != "" {
				return 1, nil
			}
			return 0, fmt.Errorf("unexpected firewall set %s element", name)
		}
	}
	return 0, fmt.Errorf("firewall set %s missing from nftables output", name)
}
