# Kella build and support matrix

| Component | Artifact or dependency | Verification scope |
|---|---|---|
| Linux agent | `kella-agent-linux-amd64`, `kella-agent-linux-arm64` | Linux with systemd, `/proc` and the capabilities required by enabled collectors. Debian Bookworm has the Postfix/Dovecot fixture. The executable and support boundary are architecture-specific. |
| Windows agent | `kella-agent-windows-amd64.exe` | Windows service, native Event Log and Windows Firewall capability reporting. See the Windows checks and pending elevated evidence in the roadmap. |
| Central API and Worker | .NET 10, versioned OCI images | A PostgreSQL 16/17 database and NATS 2.10 with JetStream. VictoriaMetrics is used for host metric series. |
| Web | React/Vite build served by nginx | Uses the central API and same-origin authentication. |
| Kubernetes reporter | `kella-operator:<version>` and manifests in `kubernetes/` | K3s 1.32 fixture for the Kubernetes APIs used by Kella. Optional namespace/node privileges are separate manifests. |
| Auxiliary scanners | ClamAV, Trivy, Falco | Run separately from the agent. Collector availability depends on supported sources and permissions. |

Build with Go 1.24.7, Python 3.11 or later, OpenSSL 3 and Docker. Set `KELLA_RELEASE_SIGNING_KEY` to an Ed25519 private PEM stored outside the checkout. Run `bash deploy/build-release.sh 0.1.0 ./out/kella-0.1.0`. The output contains architecture-specific binaries, Kubernetes manifests, an image archive, a SHA-256 list, and a detached Ed25519 signature over `release.json`. Use `--agents-only` for a bundle without images.

Distribute the public key or its fingerprint over the organization's trusted provisioning channel before distributing artifacts. Verify the manifest with that public key, then verify the listed SHA-256 hashes. Keep the release key separate from the server's agent-command key.

The build records versioned image tags and CI scans dependency manifests and runtime images with [Trivy](https://github.com/aquasecurity/trivy/releases/tag/v0.74.0). Building and scanning use disposable CI keys.

## Runtime dependencies and licenses

| Dependency | Upstream license |
|---|---|
| Go and its standard library | BSD-3-Clause |
| .NET | MIT |
| PostgreSQL | PostgreSQL License |
| NATS Server | Apache-2.0 |
| VictoriaMetrics Community | Apache-2.0 |
| React and Vite | MIT |
| nginx | BSD-2-Clause |
| Caddy | Apache-2.0 |
| Trivy and Falco | Apache-2.0 |
| ClamAV | GPL-2.0 with its upstream exceptions |
| OpenSSL 3 | Apache-2.0 |

Consult the package locks and upstream notices for the complete dependency versions and redistribution terms. Hosted AI, telephony and messaging providers have their own service terms. The release bundle keeps upstream image and package notices in their original artifacts.
