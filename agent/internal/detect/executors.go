package detect

import (
	"context"
	"os"
	"path/filepath"
	"strings"
)

// nftBinaryPresent reports whether the nft tool exists at all. On legacy
// EOL distros (CentOS 7, CloudLinux 7, Amazon Linux 2) it may be absent:
// the agent then runs monitor-only and says so via this capability instead
// of hiding behind the generic dry-run "needs-configuration".
func nftBinaryPresent(dirs []string) bool {
	for _, dir := range dirs {
		if info, err := os.Stat(filepath.Join(dir, "nft")); err == nil && info.Mode().IsRegular() {
			return true
		}
	}
	return false
}

var nftSearchDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin"}

func nftCapability(ctx context.Context, dryRun, signingKeyReady bool, probe func(context.Context, string, ...string) (string, string)) string {
	if !nftBinaryPresent(nftSearchDirs) {
		return "unavailable-monitor-only"
	}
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
