# Disposable Postfix + Dovecot host running the real Linux agent (ROADMAP 3.4–3.8).
# Build context: the agent/ directory. Used by backend MailGuardPostfixFixtureTests.
FROM golang:1.24-bookworm AS build
WORKDIR /agent
COPY . .
RUN if [ -d vendor ]; then mod=vendor; else mod=mod; fi && \
    CGO_ENABLED=0 go build -mod=$mod -trimpath -o /kella-agent ./cmd/kella-agent

FROM debian:bookworm-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends -o Dpkg::Options::=--force-unsafe-io \
        postfix dovecot-core dovecot-imapd python3 procps && rm -rf /var/lib/apt/lists/*
COPY fixtures/mail/setup.sh fixtures/mail/entrypoint.sh fixtures/mail/send.py /fixture/
RUN sh /fixture/setup.sh
COPY --from=build /kella-agent /usr/local/bin/kella-agent
ENTRYPOINT ["sh", "/fixture/entrypoint.sh"]
