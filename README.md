# SecureRooms

**SecureRooms is a C++20 TLS chat server with verifiable room history.** It supports authenticated users, concurrent terminal clients, rooms, direct messages, persisted transcripts, and a tamper-evident SHA-256 ledger for every room.

The project is intentionally small enough to understand from the source, but complete enough to run as a real local network service.

```text
client terminal  ->  TLS  ->  chat_server  ->  data/rooms/<room>.log
                                  |                  |
                                  |                  +-- hash-chained transcript
                                  +-- users.db with salted PBKDF2 password hashes
```

## Features

- TLS-encrypted TCP client/server using OpenSSL
- Concurrent clients with thread-per-session handling
- User registration and login
- Salted PBKDF2-SHA256 password storage
- Room chat with persisted history
- Direct messages with online delivery and server-side queuing
- `/history`, `/who`, `/rooms`, `/dm`, `/join`, `/verify`
- Tamper-evident room transcripts using a SHA-256 hash chain
- Automated smoke test that boots a server and drives two TLS clients

## Quick Start

After cloning or downloading the repository:

```bash
cd networked-cpp-chat
make all
make certs
```

Start the server in one terminal:

```bash
make run-server
```

Open two more terminals and connect clients:

```bash
make run-client
```

Try this in the first client:

```text
/register alice correct-horse-battery
/login alice correct-horse-battery
/join research
/say First message with a ledger receipt.
```

Try this in the second client:

```text
/register bob another-strong-password
/login bob another-strong-password
/join research
/dm alice I can see the room.
/history research 10
/verify research
```

You can also type a plain line without `/say`; the client sends it to the current room.

## Install Dependencies

### macOS

```bash
brew install openssl@3
make all
```

The Makefile asks Homebrew for the OpenSSL path automatically. If your OpenSSL install lives somewhere else:

```bash
make OPENSSL_PREFIX=/path/to/openssl all
```

### Ubuntu / Debian

```bash
sudo apt update
sudo apt install build-essential libssl-dev make
make all
```

## Commands

| Command | Description |
| --- | --- |
| `/register USER PASSWORD` | Create an account. Usernames are 3-32 characters: letters, numbers, underscore. |
| `/login USER PASSWORD` | Authenticate and enter the default `lobby` room. |
| `/join ROOM` | Switch rooms. Rooms accept letters, numbers, underscore, and dash. |
| `/say MESSAGE` | Send a message to the current room. |
| `/dm USER MESSAGE` | Send a direct message. Online users receive it immediately; the server also persists it. |
| `/history [ROOM] [N]` | Show the last `N` room messages. Defaults to the current room and 10 messages. |
| `/verify [ROOM]` | Verify the room transcript hash chain. |
| `/rooms` | List known rooms. |
| `/who` | List online users in the current room. |
| `/help` | Show available commands. |
| `/quit` | Close the client session. |

## What Makes It Different

SecureRooms does not only persist chat logs. It gives each room a simple integrity model.

Every room message is stored as:

```text
index | timestamp | sender | previous_hash | current_hash | message
```

The `current_hash` is computed from the message index, timestamp, room name, sender, previous hash, and message body. That means every row commits to the row before it.

If someone edits an old message directly in `data/rooms/research.log`, the chain no longer verifies:

```text
/verify research
alert: #research content hash mismatch at message 3 (2 records)
```

This is not a blockchain and it is not trying to be one. It is a practical audit trail for a server-owned chat transcript.

## Smoke Test

Run the end-to-end test:

```bash
make smoke
```

The smoke test:

1. Generates a local TLS certificate if needed.
2. Starts a temporary server.
3. Opens two TLS clients.
4. Registers and logs in `alice` and `bob`.
5. Joins both users to the same room.
6. Checks room broadcast, direct messages, history, and ledger verification.

Expected result:

```text
smoke ok
```

## Project Layout

```text
include/chat/
  crypto.hpp       OpenSSL-backed hashing, random bytes, PBKDF2 helpers
  store.hpp        Auth database, room history, direct messages, ledger checks
  util.hpp         Parsing, escaping, validation, timestamps

src/
  server.cpp       TLS server, command router, sessions, broadcasts
  client.cpp       Terminal TLS client
  crypto.cpp       SHA-256 and PBKDF2 implementation
  store.cpp        Persistent storage and hash-chain logic
  util.cpp         Shared utility implementation

scripts/
  smoke_test.sh    End-to-end local test
```

## Data Files

Runtime data is written under `data/` by default:

```text
data/users.db          salted password hashes
data/rooms/*.log       hash-chained room transcripts
data/dm/*.log          direct-message queues
```

`data/` is ignored by git so local users, messages, and test runs do not get committed.

## Security Model

SecureRooms is a systems-learning project with real defensive habits, not a production messenger.

What it does:

- encrypts transport with TLS
- hashes passwords with per-user salts and PBKDF2-SHA256
- validates usernames and room names before using them in file paths
- detects room-history tampering through hash-chain verification

What it does not do yet:

- end-to-end encrypt direct messages
- verify the local self-signed certificate in the demo client
- support account recovery, moderation, or permissions
- provide a hardened production deployment story

For a production-style next step, the client should pin or verify the server certificate, and direct-message payloads should use a sealed-box design such as libsodium.

## Build Targets

```bash
make all          # build server and client
make certs        # generate local self-signed TLS cert/key
make run-server   # run server on port 5555 with data/
make run-client   # connect client to 127.0.0.1:5555
make smoke        # run end-to-end test
make clean        # remove build outputs
```

## Roadmap

- Certificate pinning in the client
- `/inbox` command for queued offline direct messages
- `/edit` and `/delete` as explicit ledger events instead of file mutation
- Optional libsodium sealed boxes for direct-message payloads
- GitHub Actions build/test matrix for macOS and Ubuntu
