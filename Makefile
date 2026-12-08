.PHONY: install vectors test go-test verify protoc-py protoc-go certs-dev run clean

install:
	python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt

vectors:
	PYTHONPATH=src python3 -m matryoshka.security.gen_vectors

test: vectors
	PYTHONPATH=src python3 -m unittest discover -s tests -p "test_*.py" -v

go-test: vectors
	cd bridge && go vet ./internal/... && go test -race -v ./internal/...

verify:
	bash harness/verify.sh

# Idempotent Python gRPC stub generation (anchored regex; cross-platform, no BSD/GNU sed drift)
protoc-py:
	mkdir -p src/matryoshka/transport
	touch src/matryoshka/transport/__init__.py
	python3 -m grpc_tools.protoc -I bridge/proto \
	  --python_out=src/matryoshka/transport \
	  --grpc_python_out=src/matryoshka/transport \
	  bridge/proto/bridge.proto
	@python3 -c "import pathlib, re; p=pathlib.Path('src/matryoshka/transport/bridge_pb2_grpc.py'); t=p.read_text(); p.write_text(re.sub(r'^import bridge_pb2\b', 'from . import bridge_pb2', t, flags=re.M))"

protoc-go:
	cd bridge && protoc --go_out=. --go_opt=module=github.com/sega757/aaa-matryoshka/bridge \
	  --go-grpc_out=. --go-grpc_opt=module=github.com/sega757/aaa-matryoshka/bridge \
	  proto/bridge.proto

# Generate local mTLS certs WITH X.509v3 SAN extensions (required by Go 1.15+)
certs-dev:
	mkdir -p certs
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
	  -keyout certs/ca.key -out certs/ca.crt -days 365 -subj "/CN=matryoshka-dev-ca"
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
	  -keyout certs/server.key -out certs/server.csr -subj "/CN=bridge"
	printf "subjectAltName=DNS:bridge,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n" > certs/server.ext
	openssl x509 -req -in certs/server.csr -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial \
	  -out certs/server.crt -days 365 -extfile certs/server.ext
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
	  -keyout certs/client.key -out certs/client.csr -subj "/CN=control-plane"
	printf "subjectAltName=DNS:control-plane\nextendedKeyUsage=clientAuth\n" > certs/client.ext
	openssl x509 -req -in certs/client.csr -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial \
	  -out certs/client.crt -days 365 -extfile certs/client.ext
	rm -f certs/*.csr certs/*.ext certs/*.srl

run:
	PYTHONPATH=src python3 -m matryoshka.application.cli

clean:
	rm -rf .venv __pycache__ .pytest_cache .ruff_cache data/ certs/ bridge/host-bridge
