FROM golang:1.23.6-bookworm

ENV CGO_ENABLED=0 \
    GO111MODULE=on \
    HOME=/tmp \
    GOCACHE=/tmp/gocache \
    GOPATH=/tmp/gopath

WORKDIR /src

# Copy module manifests and pre-download dependencies for repeatable builds.
COPY go.mod go.sum ./
RUN mkdir -p /tmp/gocache /tmp/gopath && \
    go mod download && \
    chmod -R 1777 /tmp/gocache /tmp/gopath

CMD ["go", "version"]
