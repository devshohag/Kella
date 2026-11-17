FROM golang:1.24 AS build
ARG VERSION=0.1.0
WORKDIR /agent
COPY agent/ ./
RUN if [ -d vendor ]; then mod=vendor; else mod=mod; fi && CGO_ENABLED=0 go build -mod="$mod" -trimpath -ldflags "-s -w -X github.com/devshohag/kella/agent/internal/agent.Version=$VERSION" -o /kella-agent ./cmd/kella-agent

FROM alpine:3.22
RUN apk add --no-cache ca-certificates
COPY --from=build /kella-agent /usr/local/bin/kella-agent
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/kella-agent"]
