"""Produce real Dovecot stdout/stderr authentication records in an isolated fixture.

Run only in the disposable Postfix/Dovecot fixture image with --network none.
No ports are published; IMAP clients connect through the container's loopback.
"""
import imaplib
import os
import pathlib
import pwd
import socket
import subprocess
import time

if not pathlib.Path("/.dockerenv").exists() or os.environ.get("KELLA_DISPOSABLE_FIXTURE") != "1":
    raise SystemExit("Run only in an explicitly disposable Docker fixture")

with pathlib.Path("/etc/dovecot/local.conf").open("a") as config:
    config.write("""
log_path = /dev/stderr
info_log_path = /dev/stdout
first_valid_uid = 1
mail_location = maildir:~/Maildir
service imap-login {
  inet_listener imap {
    address = 127.0.0.1
    port = 143
  }
}
""")
account = pwd.getpwnam("mail")
home = pathlib.Path("/var/mail/tenant-a.test/alice")
home.mkdir(parents=True, exist_ok=True)
os.chown(home, account.pw_uid, account.pw_gid)
home.chmod(0o700)
server = subprocess.Popen(["dovecot", "-F"])
try:
    for attempt in range(100):
        if server.poll() is not None:
            raise SystemExit("Fixture Dovecot did not start")
        try:
            with socket.create_connection(("127.0.0.1", 143), timeout=0.2):
                break
        except OSError:
            time.sleep(0.1)
    else:
        raise SystemExit("Fixture IMAP listener was not ready")

    client = imaplib.IMAP4("127.0.0.1", 143, timeout=10)
    try:
        client.login("alice@tenant-a.test", "alice-fixture-password")
        client.logout()
    finally:
        try:
            client.shutdown()
        except OSError:
            pass  # logout already closes the socket on supported Python versions.

    client = imaplib.IMAP4("127.0.0.1", 143, timeout=15)
    try:
        try:
            client.login("alice@tenant-a.test", "invalid-fixture-password")
        except imaplib.IMAP4.error:
            pass
        else:
            raise SystemExit("Fixture accepted an invalid password")
    finally:
        client.shutdown()
    time.sleep(1)
    print("fixture-only", flush=True)
    print("KELLA_DOVECOT_AUTH_READY", flush=True)
    while server.poll() is None:
        time.sleep(1)
finally:
    server.terminate()
    server.wait(timeout=10)
