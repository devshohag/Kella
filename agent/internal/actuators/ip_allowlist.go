package actuators

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"
)

func (r *Runner) checkCloudAddress(ctx context.Context, target net.IP) error {
	addresses, err := r.cloudAddresses(ctx)
	if err != nil {
		return err
	}
	if addressListed(target, nil, addresses) {
		return ErrAllowlisted
	}
	return nil
}

func (r *Runner) cloudAddresses(ctx context.Context) ([]net.IP, error) {
	if literal := net.ParseIP(r.cloudHost); literal != nil {
		return []net.IP{literal}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	addresses, err := r.lookupIP(ctx, "ip", r.cloudHost)
	if err != nil {
		return nil, fmt.Errorf("resolve control-plane addresses before block: %w", err)
	}
	if len(addresses) == 0 {
		return nil, errors.New("no control-plane addresses available for block safety check")
	}
	return addresses, nil
}

func addressListed(ip net.IP, networks []*net.IPNet, addresses []net.IP) bool {
	for _, network := range networks {
		if network.Contains(ip) || (ip.To4() != nil && len(network.Mask) == net.IPv6len && mappedNetworkContains(network, ip)) {
			return true
		}
	}
	for _, address := range addresses {
		if address.Equal(ip) {
			return true
		}
	}
	return false
}

func mappedNetworkContains(network *net.IPNet, ip net.IP) bool {
	// net.IPNet.Contains converts IPv4-mapped targets to IPv4 before matching.
	mapped := ip.To16()
	masked := mapped.Mask(network.Mask)
	return len(masked) == net.IPv6len && string(masked) == string(network.IP)
}
