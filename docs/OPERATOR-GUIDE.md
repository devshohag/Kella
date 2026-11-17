# Operate Kella on a single central host

The central host runs the dashboard, API, worker and storage services. A protected mail, web or PBX host runs an agent that connects outbound to the central HTTPS API. The central panel can share a host with Meghly or another application. Protected hosts do not need their own dashboard.

## Build and verify the bundle

Use the [support matrix](SUPPORT-MATRIX.md) for build tools and platform coverage. Supply your release signing key from outside the checkout, build the version you intend to deploy, and verify the bundle using the public key you provisioned separately.

```sh
KELLA_RELEASE_SIGNING_KEY=/secure/release-key.pem sh -c 'bash deploy/build-release.sh 0.1.0 ./out/kella-0.1.0'
sh deploy/verify-bundle.sh ./out/kella-0.1.0 /secure/trusted-kella-release.pem
docker load -i ./out/kella-0.1.0/kella-images.tar
```

Keep the verified runtime bundle intact. Installer scripts, the agent binaries, Kubernetes manifests and the bundled image archive each have a digest in the signed manifest. Use a distinct signing key for agent commands.

## Start the central stack

Copy `central.env.example` and `providers.env.example` inside the bundle's `central` directory. Protect the copies with mode 0600. Set the release version, domain, public HTTPS URL, independent database passwords and the JWT and command-signing keys. Use random hexadecimal database passwords to keep their values unambiguous in connection strings. The command key is a 32-byte Base64 Ed25519 seed. Set additional provider credentials in the separate provider file.

```sh
cd ./out/kella-0.1.0/central
umask 077
cp central.env.example central.env
cp providers.env.example providers.env
# Edit central.env to set the domain, runtime passwords and keys before startup.
docker compose --env-file central.env -f compose.yml up -d
docker compose --env-file central.env -f compose.yml ps -a
```

The migration container uses the database owner credential. A second container provisions the restricted runtime role and grants. The API and Worker use that runtime role. PostgreSQL, JetStream and VictoriaMetrics have no published ports. The gateway publishes HTTP and HTTPS, normally 80 and 443. Point the domain's public DNS records at the host and make the certificate challenge reachable before using a public certificate.

To coexist beside an existing reverse proxy, choose unused bound ports and a distinct project and volume names. A common setup is to bind the gateway on loopback, set `KELLA_DOMAIN=http://kella.internal`, forward the existing HTTPS vhost to the gateway's HTTP port and retain the actual HTTPS address in `KELLA_PUBLIC_URL`. The existing reverse proxy owns certificate issuance in that setup.

Create the first organization manually from the central host. The password is read from the operator shell environment and is never an argument to the organization command.

```bash
export Kella__OrgAdmin__Actor=ops
read -r -s -p 'Owner password: ' Kella__OrgAdmin__OwnerPassword
export Kella__OrgAdmin__OwnerPassword
docker compose --env-file central.env -f compose.yml run --rm \
  -e Kella__OrgAdmin__Actor -e Kella__OrgAdmin__OwnerPassword \
  migrate org-admin create 'Example Operations' ops@example.com 'Kella Owner' en
unset Kella__OrgAdmin__OwnerPassword
```

Sign in through the HTTPS domain and complete TOTP setup. Check `/health`, gateway logs, API health, and the processing counters in the dashboard. A central host outage interrupts dashboards, ingestion and remote commands. The agent retains already queued events on its host up to its disk limit.

## Install and maintain agents

### Linux

Create a one-use enrollment key under **Servers**. On the protected host, transfer the verified bundle and provision the release public key through your trusted channel. Run the installer with the central API address and the key.

```sh
sudo sh ./install.sh --release-public-key ./trusted-kella-release.pem \
  --cloud https://kella.example.com --key ONE_USE_ENROLLMENT_KEY
sudo sh ./install.sh --diagnostics
sudo journalctl -u kella-agent -n 60
```

Outbound TCP 443 to Kella is required. The service uses root on Linux for host discovery and approved local enforcement. Installation writes the systemd unit, executable, and Kella's own configuration and state. New configurations start in dry-run with signed commands required. Review capabilities and the target's allowlist before enabling actions.

With a newer verified release, run `sudo sh ./update-agent.sh --release-public-key ./trusted-kella-release.pem`. The installer checks the signed manifest and the candidate's configuration. A failed start restores the previous executable. If interrupted, run `--recover` before retrying. Use `--rollback` for the previous executable, `--disable` to pause updates, and `--enable` to resume. Configuration, token, and queued data stay in their original paths. Run `sudo sh ./install.sh --uninstall` to remove the service and executable while retaining those files.

### Postfix/Dovecot and PBX

Start with observation and compare server capability output against actual service configuration. The agent supports the standard Postfix and Dovecot layouts described in [the specification](SPEC.md). Sender holds require the exact managed sender-map hook and sender-login enforcement before allow rules. If those checks fail, capability status explains which prerequisite is missing. Editing a production mail service is an operator change outside the installer.

For Asterisk, configure the PJSIP SECURITY log and dedicated CEL CSV. Apply the documented guarded trunk pattern to a test trunk before enabling an approval-controlled action. For FreeSWITCH, bind the Event Socket to IPv4 loopback and set `KELLA_FREESWITCH_EVENT_PASSWORD` in the agent's service environment. Configure the documented channel variables. Agent installation preserves application and dialplan files. [PBX and mail source contract](SPEC.md)

### Windows

Use the amd64 release and the bundled `windows-agent.example.yaml`. Put the central URL and the one-use key in the private config. From an elevated PowerShell:

```powershell
.\install-windows.ps1 -Operation Install -ReleaseDirectory . -ReleasePublicKey .\trusted-kella-release.pem -ConfigPath .\agent.yaml
.\install-windows.ps1 -Operation Start
.\install-windows.ps1 -Operation Diagnostics
```

Windows defaults to LocalService. Select Security log permissions only where needed. The Windows Firewall actuator requires an appropriately privileged deployment. Service and command events are available in the Windows Event Log. The installer retains installed configuration unless the operator opts into replacing it. Use the `Update`, `RollBack`, `Recover`, `DisableUpdates`, `EnableUpdates` and `Uninstall` operations for maintenance. Elevated end-to-end evidence for Phase 6 is listed in the handoff.

### Kubernetes and scanners

The Kubernetes reporter uses a single cluster identity, a dedicated ServiceAccount and a PVC-backed queue. Set `cloudUrl`, the cluster name and namespace list in the verified manifest. Provision its enrollment Secret, then apply the namespace-scoped roles for the namespaces you intend to monitor. Node-read and rollout permissions are optional separate RBAC manifests. Check image accessibility from each node before deploying. For updates, verify the new image archive and manifest, preserve the PVC, apply the new image version and check `kubectl rollout status`. Use `kubectl rollout undo` while the prior image and configuration are still compatible.

The host supplies ClamAV, Trivy or Falco as needed. They run independently of Kella, with their own signature/database, credentials and permission limits. Keep Falco's input log owner-controlled and check scanner health and capability cards before relying on detections.

## Back up, restore and retain data

Export `KELLA_CENTRAL_ENV` pointing to the central environment file when running these scripts. Keep backups encrypted and outside the application host. The PostgreSQL dump holds organizations, credentials and guard history, the durable event journal, incidents and actions, command queue state, analysis and summary records. The database snapshot does not contain the agent's local unsent events, JetStream filesystem state, VictoriaMetrics series, TLS volumes, runtime secrets or provider histories. Preserve those independently according to your service requirements.

```sh
export KELLA_CENTRAL_ENV=./central.env
sh ./backup.sh /backups/kella-2026-11-16
sh ./restore-drill.sh /backups/kella-2026-11-16 kella_restore_drill
```

The drill restores into a newly created, isolated database. Apply migrations with the owner connection and verify access using the restricted runtime role before cutting over a restored deployment. In a disaster recovery with an empty broker, keep API and Worker stopped while applying `recover-events.sql` to the restored database. Only receipts with stored events and pending processing are queued again. Existing command acknowledgements in the dump are preserved. Commands whose external effects occurred after the snapshot need reconciliation with the actual servers before resuming enforcement.

Run `prepare-partitions.sh` monthly to create upcoming UTC event partitions. Run `retention.sh ORG_UUID EVENT_DAYS SUMMARY_DAYS` first to preview eligible records. Add `--apply` to remove up to 5,000 old rows of each type in that organization per run. Unprocessed event receipts and in-flight summary deliveries are preserved. Set VictoriaMetrics retention with `KELLA_METRICS_RETENTION`. Dashboard exports obey the signed-in scope, with five-minute links. Backups and previously downloaded files have their own retention policy.

## Central update and rollback

Before loading new images, take and verify a backup and retain the previous bundle. Update `KELLA_VERSION`, run the migration and runtime grants jobs for that version, then start the API, Worker, Web and gateway. Verify health, login, event publication and command processing in a controlled deployment. Application rollback is safe only with a compatible database schema. If the schema changed incompatibly, restore the tested backup to a separate database and cut over explicitly. Preserve the current database and pending command state for reconciliation.
