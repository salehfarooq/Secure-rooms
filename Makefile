CXX ?= clang++
OPENSSL_PREFIX ?= $(shell brew --prefix openssl@3 2>/dev/null || echo /opt/homebrew/opt/openssl@3)

CXXFLAGS ?= -std=c++20 -Wall -Wextra -pedantic -O2
CPPFLAGS += -Iinclude -I$(OPENSSL_PREFIX)/include
LDFLAGS += -L$(OPENSSL_PREFIX)/lib
LDLIBS += -lssl -lcrypto -pthread

SRC_COMMON := src/crypto.cpp src/store.cpp src/util.cpp
SERVER_SRC := src/server.cpp $(SRC_COMMON)
CLIENT_SRC := src/client.cpp

.PHONY: all clean certs run-server run-client smoke

all: bin/chat_server bin/chat_client

bin:
	mkdir -p bin

bin/chat_server: $(SERVER_SRC) | bin
	$(CXX) $(CXXFLAGS) $(CPPFLAGS) $(SERVER_SRC) $(LDFLAGS) $(LDLIBS) -o $@

bin/chat_client: $(CLIENT_SRC) | bin
	$(CXX) $(CXXFLAGS) $(CPPFLAGS) $(CLIENT_SRC) $(LDFLAGS) $(LDLIBS) -o $@

certs:
	mkdir -p certs
	openssl req -x509 -newkey rsa:2048 -keyout certs/server.key -out certs/server.crt -days 365 -nodes -subj "/CN=localhost"

run-server: all certs
	./bin/chat_server 5555 certs/server.crt certs/server.key data

run-client: all
	./bin/chat_client 127.0.0.1 5555

smoke: all certs
	./scripts/smoke_test.sh

clean:
	rm -rf bin build
