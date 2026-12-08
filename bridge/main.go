package main

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/sega757/aaa-matryoshka/bridge/internal/guard"
	pb "github.com/sega757/aaa-matryoshka/bridge/proto"
)

func envStr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envPosInt(key string, def int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		log.Fatalf("[HostBridge] FATAL: %s must be positive integer, got %q", key, raw)
	}
	return n
}

type bridgeServer struct {
	pb.UnimplementedHostBridgeServiceServer
	keyring    map[string]ed25519.PublicKey
	aud        string
	policy     *guard.Policy
	replay     *guard.ReplayCache
	execSem    chan struct{}
	timeout    time.Duration
	waitDelay  time.Duration
	maxOut     int
}

func (s *bridgeServer) StreamExecution(stream pb.HostBridgeService_StreamExecutionServer) error {
	for {
		req, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}

		now := time.Now().Unix()
		deny := func(code string) error {
			return stream.Send(&pb.ExecutionResponse{
				CommandId:    req.CommandId,
				ExitCode:     126,
				IsCompleted:  true,
				RejectReason: code,
			})
		}

		claims, err := guard.VerifyTokenV2(s.keyring, req.CapabilityToken, s.aud, now)
		if err != nil {
			if serr := deny(guard.RejectCode(err)); serr != nil {
				return serr
			}
			continue
		}
		action, err := guard.BindAction(req.ActionJson, claims)
		if err != nil {
			if serr := deny(guard.RejectCode(err)); serr != nil {
				return serr
			}
			continue
		}
		ex, err := guard.ParseShellExec(action)
		if err != nil {
			if serr := deny(guard.RejectCode(err)); serr != nil {
				return serr
			}
			continue
		}
		pinnedBin, resolvedCwd, err := s.policy.ResolveExec(ex)
		if err != nil {
			if serr := deny(guard.RejectCode(err)); serr != nil {
				return serr
			}
			continue
		}
		if err := s.replay.Admit(claims.Jti, claims.Exp, now); err != nil {
			if serr := deny(guard.RejectCode(err)); serr != nil {
				return serr
			}
			continue
		}

		// Backpressure: bounded concurrent executions
		select {
		case s.execSem <- struct{}{}:
		case <-stream.Context().Done():
			return stream.Context().Err()
		}

		res, runErr := guard.Run(stream.Context(), pinnedBin, ex.Args, resolvedCwd, s.timeout, s.waitDelay, s.maxOut)
		<-s.execSem

		if runErr != nil {
			if serr := deny(guard.RejectCode(runErr)); serr != nil {
				return serr
			}
			continue
		}

		const chunkSize = 32768
		for off := 0; off < len(res.Stdout); off += chunkSize {
			end := off + chunkSize
			if end > len(res.Stdout) {
				end = len(res.Stdout)
			}
			if serr := stream.Send(&pb.ExecutionResponse{
				CommandId:   req.CommandId,
				StdoutChunk: res.Stdout[off:end],
			}); serr != nil {
				return serr
			}
		}
		for off := 0; off < len(res.Stderr); off += chunkSize {
			end := off + chunkSize
			if end > len(res.Stderr) {
				end = len(res.Stderr)
			}
			if serr := stream.Send(&pb.ExecutionResponse{
				CommandId:   req.CommandId,
				StderrChunk: res.Stderr[off:end],
			}); serr != nil {
				return serr
			}
		}

		reason := ""
		if res.TimedOut {
			reason = "timeout"
		}
		if serr := stream.Send(&pb.ExecutionResponse{
			CommandId:    req.CommandId,
			ExitCode:     int32(res.ExitCode),
			IsCompleted:  true,
			RejectReason: reason,
			Truncated:    res.Truncated,
		}); serr != nil {
			return serr
		}
	}
}

func main() {
	// Fail-fast Zero-Trust config: Bridge holds ONLY Ed25519 PUBLIC keys (never private key).
	keyringJSON := envStr("BRIDGE_PUBLIC_KEYRING_JSON", "")
	if keyringJSON == "" {
		log.Fatal("[HostBridge] FATAL: BRIDGE_PUBLIC_KEYRING_JSON is required (fail-closed)")
	}
	var rawKR map[string]string
	if err := json.Unmarshal([]byte(keyringJSON), &rawKR); err != nil {
		log.Fatalf("[HostBridge] FATAL: invalid BRIDGE_PUBLIC_KEYRING_JSON: %v", err)
	}
	keyring, err := guard.ParseKeyringHex(rawKR)
	if err != nil {
		log.Fatalf("[HostBridge] FATAL: %v", err)
	}

	aud := envStr("HOST_BRIDGE_AUD", "bridge-node-01")
	listen := envStr("HOST_BRIDGE_LISTEN", ":50051")
	dirs := strings.Split(envStr("ALLOWED_DIRS", "/workspace"), ",")
	cmds := strings.Split(envStr("ALLOWED_COMMANDS", "pytest,python3,cat,echo,ls,git"), ",")
	timeoutMs := envPosInt("EXEC_TIMEOUT_MS", 30000)
	maxOut := envPosInt("MAX_OUTPUT_BYTES", 1048576)
	maxConc := envPosInt("MAX_CONCURRENT_EXECS", 4)

	policy, err := guard.NewPolicy(dirs, cmds)
	if err != nil {
		log.Fatalf("[HostBridge] FATAL policy init: %v", err)
	}

	opts := []grpc.ServerOption{
		grpc.MaxRecvMsgSize(2 * 1024 * 1024),
		grpc.MaxConcurrentStreams(16),
	}

	if envStr("HOST_BRIDGE_TLS", "true") == "true" {
		cert, err := tls.LoadX509KeyPair(envStr("TLS_CERT", "/certs/server.crt"), envStr("TLS_KEY", "/certs/server.key"))
		if err != nil {
			log.Fatalf("[HostBridge] FATAL: failed to load server keypair: %v", err)
		}
		caPEM, err := os.ReadFile(envStr("TLS_CA", "/certs/ca.crt"))
		if err != nil {
			log.Fatalf("[HostBridge] FATAL: failed to read CA cert: %v", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			log.Fatal("[HostBridge] FATAL: invalid CA PEM")
		}
		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    pool,
			MinVersion:   tls.VersionTLS13,
		}
		opts = append(opts, grpc.Creds(credentials.NewTLS(tlsCfg)))
		log.Println("[HostBridge] mTLS enabled (TLS 1.3 + RequireAndVerifyClientCert)")
	} else {
		log.Println("[HostBridge] WARNING: plaintext dev mode (Ed25519 capability tokens still enforced)")
	}

	lis, err := net.Listen("tcp", listen)
	if err != nil {
		log.Fatalf("[HostBridge] FATAL listen %s: %v", listen, err)
	}

	srv := grpc.NewServer(opts...)
	pb.RegisterHostBridgeServiceServer(srv, &bridgeServer{
		keyring:   keyring,
		aud:       aud,
		policy:    policy,
		replay:    guard.NewReplayCache(10000),
		execSem:   make(chan struct{}, maxConc),
		timeout:   time.Duration(timeoutMs) * time.Millisecond,
		waitDelay: 2 * time.Second,
		maxOut:    maxOut,
	})

	log.Printf("[HostBridge] listening on %s aud=%s dirs=%v max_conc=%d timeout=%dms",
		listen, aud, policy.AllowedDirs, maxConc, timeoutMs)
	if err := srv.Serve(lis); err != nil {
		log.Fatalf("[HostBridge] serve failed: %v", err)
	}
}
