FROM golang:1.22-alpine AS builder
RUN apk add --no-cache protoc protobuf-dev git
RUN go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.33.0 && \
    go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.3.0
WORKDIR /src
COPY go.mod ./
COPY . .
RUN protoc --go_out=. --go_opt=module=github.com/sega757/aaa-matryoshka/bridge \
    --go-grpc_out=. --go-grpc_opt=module=github.com/sega757/aaa-matryoshka/bridge \
    proto/bridge.proto
RUN go mod tidy && CGO_ENABLED=0 go build -ldflags="-s -w" -o /host-bridge .

FROM alpine:3.20
RUN apk add --no-cache ca-certificates python3 py3-pytest git && \
    mkdir -p /workspace && chown 65534:65534 /workspace
COPY --from=builder /host-bridge /usr/local/bin/host-bridge
USER 65534:65534
WORKDIR /workspace
EXPOSE 50051
ENTRYPOINT ["host-bridge"]
