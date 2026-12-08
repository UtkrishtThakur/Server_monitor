FROM golang:1.23.6-bookworm

ENV CGO_ENABLED=0 \
    GO111MODULE=on

WORKDIR /src

# Pre-create writable cache directories for non-root UID execution
RUN mkdir -p /tmp/gocache /tmp/gopath && chmod -R 1777 /tmp/gocache /tmp/gopath

CMD ["go", "version"]
