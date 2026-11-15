"""Submit fixture mail through the local Postfix instance.

send.py smtp USER PASSWORD FROM COUNT   authenticated submission on port 25
send.py open FROM TO COUNT              unauthenticated delivery to a local recipient
send.py local COUNT                     sendmail(1) pickup submission, as PHP mail() does
Prints one line per message: ok or the SMTP error.
"""
import smtplib
import subprocess
import sys

def message(sender, recipient, i):
    return f"From: <{sender}>\r\nTo: <{recipient}>\r\nSubject: fixture {i}\r\n\r\nfixture body {i}\r\n"

mode = sys.argv[1]
if mode == "smtp":
    user, password, sender, count = sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])
    with smtplib.SMTP("127.0.0.1", 25, timeout=10) as smtp:
        smtp.login(user, password)
        for i in range(count):
            recipient = f"lead{i}@recipient.example"
            try:
                smtp.sendmail(sender, [recipient], message(sender, recipient, i))
                print("ok")
            except smtplib.SMTPException as error:
                print(f"error {error}")
elif mode == "open":
    sender, recipient, count = sys.argv[2], sys.argv[3], int(sys.argv[4])
    with smtplib.SMTP("127.0.0.1", 25, timeout=10) as smtp:
        for i in range(count):
            smtp.sendmail(sender, [recipient], message(sender, recipient, i))
            print("ok")
elif mode == "local":
    for i in range(int(sys.argv[2])):
        body = message("www-data@mail.fixture.test", f"lead{i}@recipient.example", i)
        subprocess.run(["/usr/sbin/sendmail", "-t", "-i"], input=body.encode(), check=True,
                       user="www-data")
        print("ok")
