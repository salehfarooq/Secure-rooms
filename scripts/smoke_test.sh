#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PORT="${PORT:-5566}"
DATA_DIR="$(mktemp -d /tmp/secure-rooms-data.XXXXXX)"
LOG_FILE="$(mktemp /tmp/secure-rooms-server.XXXXXX).log"

cleanup() {
  if [[ -n "${SERVER_PID:-}" ]]; then
    kill "$SERVER_PID" >/dev/null 2>&1 || true
    wait "$SERVER_PID" >/dev/null 2>&1 || true
  fi
  rm -rf "$DATA_DIR"
}
trap cleanup EXIT

"$ROOT/bin/chat_server" "$PORT" "$ROOT/certs/server.crt" "$ROOT/certs/server.key" "$DATA_DIR" >"$LOG_FILE" 2>&1 &
SERVER_PID=$!
sleep 1

python3 - "$PORT" <<'PY'
import socket
import ssl
import sys
import time

port = int(sys.argv[1])

def connect():
    ctx = ssl._create_unverified_context()
    sock = socket.create_connection(("127.0.0.1", port), timeout=3)
    tls = ctx.wrap_socket(sock, server_hostname="localhost")
    tls.settimeout(0.25)
    return tls

def send(sock, line):
    sock.sendall((line + "\n").encode())
    time.sleep(0.08)

def drain(sock):
    chunks = []
    while True:
        try:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk.decode())
        except (socket.timeout, ssl.SSLWantReadError):
            break
    return "".join(chunks)

alice = connect()
bob = connect()
drain(alice)
drain(bob)

for sock, user in [(alice, "alice"), (bob, "bob")]:
    send(sock, f"/register {user} correct-horse-battery")
    send(sock, f"/login {user} correct-horse-battery")
    send(sock, "/join research")
    drain(sock)

send(alice, "/say compressed logs need receipts")
time.sleep(0.2)
bob_seen = drain(bob)
assert "compressed logs need receipts" in bob_seen, bob_seen

send(bob, "/dm alice got it")
time.sleep(0.2)
alice_seen = drain(alice)
assert "[dm] bob: got it" in alice_seen, alice_seen

send(alice, "/verify research")
verify = drain(alice)
assert "ledger verified" in verify, verify

send(alice, "/history research 1")
history = drain(alice)
assert "compressed logs need receipts" in history, history

send(alice, "/quit")
send(bob, "/quit")
alice.close()
bob.close()
print("smoke ok")
PY

echo "server log: $LOG_FILE"
