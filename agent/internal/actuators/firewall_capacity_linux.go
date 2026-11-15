package actuators

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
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
	elements, err := firewallSetElements(output, name)
	return len(elements), err
}

func firewallSetElements(output, name string) ([]json.RawMessage, error) {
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
		return nil, fmt.Errorf("decode firewall set %s: %w", name, err)
	}
	for _, object := range data.Objects {
		if set := object.Set; set != nil && set.Family == "inet" && set.Table == "kella" && set.Name == name {
			if len(set.Elements) == 0 {
				return nil, nil
			}
			var elements []json.RawMessage
			if set.Elements[0] == '[' {
				if err := json.Unmarshal(set.Elements, &elements); err != nil {
					return nil, fmt.Errorf("decode firewall set %s elements: %w", name, err)
				}
				return elements, nil
			}
			var single string
			if set.Elements[0] == '"' && json.Unmarshal(set.Elements, &single) == nil {
				return []json.RawMessage{set.Elements}, nil
			}
			var wrapped struct {
				Element *struct {
					Value string `json:"val"`
				} `json:"elem"`
			}
			if json.Unmarshal(set.Elements, &wrapped) == nil && wrapped.Element != nil && wrapped.Element.Value != "" {
				return []json.RawMessage{set.Elements}, nil
			}
			return nil, fmt.Errorf("unexpected firewall set %s element", name)
		}
	}
	return nil, fmt.Errorf("firewall set %s missing from nftables output", name)
}

func firewallSetContains(output, name string, target net.IP) (bool, error) {
	elements, err := firewallSetElements(output, name)
	if err != nil {
		return false, err
	}
	for _, element := range elements {
		var address string
		if json.Unmarshal(element, &address) != nil {
			var wrapped struct {
				Element struct {
					Value string `json:"val"`
				} `json:"elem"`
			}
			if err := json.Unmarshal(element, &wrapped); err != nil {
				return false, fmt.Errorf("decode firewall address: %w", err)
			}
			address = wrapped.Element.Value
		}
		ip := net.ParseIP(address)
		if ip == nil {
			return false, fmt.Errorf("unrecognized address in firewall set %s", name)
		}
		if ip.Equal(target) {
			return true, nil
		}
	}
	return false, nil
}
