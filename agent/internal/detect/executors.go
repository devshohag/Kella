package detect

import (
	"context"
	"strings"
)

func nftCapability(ctx context.Context, dryRun, signingKeyReady bool, probe func(context.Context, string, ...string) (string, string)) string {
	if dryRun || !signingKeyReady {
		return "needs-configuration"
	}
	for _, set := range []string{"kella_block", "kella_block6"} {
		output, status := probe(ctx, "nft", "-t", "list", "set", "inet", "kella", set)
		if status == "available" {
			continue
		}
		if status == "degraded" {
			switch {
			case strings.Contains(output, "Operation not permitted"), strings.Contains(output, "Permission denied"):
				return "permission-denied"
			case strings.Contains(output, "No such file or directory"):
				return "needs-configuration"
			}
		}
		return status
	}
	return "available"
}
