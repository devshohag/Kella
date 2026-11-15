FROM golang:1.24 AS build
WORKDIR /agent
COPY agent/go.mod agent/go.sum ./
RUN go mod download
COPY agent/ ./
RUN CGO_ENABLED=0 go build -trimpath -o /kella-agent ./cmd/kella-agent

FROM alpine:3.22
RUN apk add --no-cache ca-certificates
COPY --from=build /kella-agent /usr/local/bin/kella-agent
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/kella-agent"]
