#include "chat/store.hpp"
#include "chat/util.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

struct ClientSession {
    int fd{-1};
    SSL* ssl{nullptr};
    std::string user;
    std::string room{"lobby"};
    std::mutex write_mutex;
    std::atomic_bool alive{true};
};

bool send_line(const std::shared_ptr<ClientSession>& session, std::string line) {
    line.push_back('\n');
    std::scoped_lock lock(session->write_mutex);
    const char* data = line.data();
    int remaining = static_cast<int>(line.size());
    while (remaining > 0) {
        const int written = SSL_write(session->ssl, data, remaining);
        if (written <= 0) {
            session->alive = false;
            return false;
        }
        data += written;
        remaining -= written;
    }
    return true;
}

std::optional<std::string> read_line(SSL* ssl) {
    std::string line;
    char ch = '\0';
    while (true) {
        const int read = SSL_read(ssl, &ch, 1);
        if (read <= 0) {
            return std::nullopt;
        }
        if (ch == '\n') {
            return chat::trim(line);
        }
        if (ch != '\r') {
            line.push_back(ch);
        }
        if (line.size() > 4096) {
            return std::nullopt;
        }
    }
}

[[noreturn]] void die_ssl(const std::string& message) {
    std::cerr << message << '\n';
    ERR_print_errors_fp(stderr);
    std::exit(1);
}

class ChatServer {
public:
    ChatServer(int port, const std::string& cert_path, const std::string& key_path, const std::string& data_dir)
        : port_(port), store_(data_dir) {
        SSL_library_init();
        SSL_load_error_strings();
        OpenSSL_add_ssl_algorithms();

        ctx_ = SSL_CTX_new(TLS_server_method());
        if (!ctx_) {
            die_ssl("failed to create TLS context");
        }
        SSL_CTX_set_min_proto_version(ctx_, TLS1_2_VERSION);
        if (SSL_CTX_use_certificate_file(ctx_, cert_path.c_str(), SSL_FILETYPE_PEM) != 1) {
            die_ssl("failed to load TLS certificate: " + cert_path);
        }
        if (SSL_CTX_use_PrivateKey_file(ctx_, key_path.c_str(), SSL_FILETYPE_PEM) != 1) {
            die_ssl("failed to load TLS private key: " + key_path);
        }
    }

    ~ChatServer() {
        if (server_fd_ >= 0) {
            close(server_fd_);
        }
        SSL_CTX_free(ctx_);
    }

    void run() {
        server_fd_ = socket(AF_INET, SOCK_STREAM, 0);
        if (server_fd_ < 0) {
            throw std::runtime_error("socket failed");
        }

        int yes = 1;
        setsockopt(server_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_ANY);
        address.sin_port = htons(static_cast<std::uint16_t>(port_));
        if (bind(server_fd_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0) {
            throw std::runtime_error(std::string("bind failed: ") + std::strerror(errno));
        }
        if (listen(server_fd_, 32) < 0) {
            throw std::runtime_error("listen failed");
        }

        std::cout << "secure-chat server listening on 0.0.0.0:" << port_ << std::endl;
        while (true) {
            sockaddr_in client_addr{};
            socklen_t len = sizeof(client_addr);
            const int client_fd = accept(server_fd_, reinterpret_cast<sockaddr*>(&client_addr), &len);
            if (client_fd < 0) {
                continue;
            }
            SSL* ssl = SSL_new(ctx_);
            SSL_set_fd(ssl, client_fd);
            if (SSL_accept(ssl) != 1) {
                SSL_free(ssl);
                close(client_fd);
                continue;
            }

            auto session = std::make_shared<ClientSession>();
            session->fd = client_fd;
            session->ssl = ssl;
            {
                std::scoped_lock lock(sessions_mutex_);
                sessions_.push_back(session);
            }
            std::thread(&ChatServer::handle_client, this, session).detach();
        }
    }

private:
    int port_{};
    chat::Store store_;
    SSL_CTX* ctx_{nullptr};
    int server_fd_{-1};
    std::mutex sessions_mutex_;
    std::vector<std::shared_ptr<ClientSession>> sessions_;

    void handle_client(std::shared_ptr<ClientSession> session) {
        send_line(session, "Welcome to SecureRooms. Use /register, /login, /help, /quit.");
        while (session->alive) {
            auto input = read_line(session->ssl);
            if (!input) {
                break;
            }
            if (input->empty()) {
                continue;
            }
            if (!execute(session, *input)) {
                break;
            }
        }
        const auto user = session->user;
        session->alive = false;
        remove_session(session);
        if (!user.empty()) {
            broadcast(session->room, "* " + user + " left " + session->room, session);
        }
        SSL_shutdown(session->ssl);
        SSL_free(session->ssl);
        close(session->fd);
    }

    bool execute(const std::shared_ptr<ClientSession>& session, const std::string& input) {
        std::string line = input;
        if (!chat::starts_with(line, "/")) {
            line = "/say " + line;
        }

        const auto command_parts = chat::split_ws(line.substr(1), 2);
        if (command_parts.empty()) {
            return true;
        }
        const std::string command = command_parts[0];
        const std::string rest = command_parts.size() > 1 ? command_parts[1] : "";

        if (command == "quit") {
            send_line(session, "bye");
            return false;
        }
        if (command == "help") {
            send_line(session, "commands: /register USER PASS | /login USER PASS | /join ROOM | /say TEXT | /dm USER TEXT | /history [ROOM] [N] | /verify [ROOM] | /rooms | /who | /quit");
            return true;
        }
        if (command == "register") {
            const auto args = chat::split_ws(rest, 2);
            if (args.size() != 2) {
                send_line(session, "usage: /register USER PASSWORD");
                return true;
            }
            std::string detail;
            const bool ok = store_.register_user(args[0], args[1], detail);
            send_line(session, ok ? "ok: " + detail : "error: " + detail);
            return true;
        }
        if (command == "login") {
            const auto args = chat::split_ws(rest, 2);
            if (args.size() != 2) {
                send_line(session, "usage: /login USER PASSWORD");
                return true;
            }
            if (!store_.verify_user(args[0], args[1])) {
                send_line(session, "error: invalid credentials");
                return true;
            }
            session->user = args[0];
            session->room = "lobby";
            send_line(session, "ok: logged in as " + session->user + " in #lobby");
            broadcast("lobby", "* " + session->user + " joined lobby", session);
            return true;
        }

        if (session->user.empty()) {
            send_line(session, "error: login required");
            return true;
        }

        if (command == "join") {
            if (!chat::is_valid_room(rest)) {
                send_line(session, "usage: /join ROOM (letters, numbers, underscore, dash)");
                return true;
            }
            session->room = rest;
            send_line(session, "ok: joined #" + session->room);
            for (const auto& record : store_.room_history(session->room, 5)) {
                send_line(session, "#" + session->room + "[" + std::to_string(record.index) + "] " + record.sender + ": " + record.message);
            }
            broadcast(session->room, "* " + session->user + " joined #" + session->room, session);
            return true;
        }

        if (command == "say") {
            if (rest.empty()) {
                send_line(session, "usage: /say MESSAGE");
                return true;
            }
            const auto record = store_.append_room_message(session->room, session->user, rest);
            broadcast(session->room, "#" + session->room + "[" + std::to_string(record.index) + "] " + session->user + ": " + rest, nullptr);
            return true;
        }

        if (command == "dm") {
            const auto args = chat::split_ws(rest, 2);
            if (args.size() != 2 || !chat::is_valid_username(args[0])) {
                send_line(session, "usage: /dm USER MESSAGE");
                return true;
            }
            store_.append_dm(session->user, args[0], args[1]);
            const std::size_t delivered = deliver_dm(args[0], "[dm] " + session->user + ": " + args[1]);
            send_line(session, delivered > 0 ? "ok: delivered" : "ok: queued for " + args[0]);
            return true;
        }

        if (command == "history") {
            auto args = chat::split_ws(rest);
            std::string room = session->room;
            std::size_t limit = 10;
            if (args.size() == 1) {
                if (std::all_of(args[0].begin(), args[0].end(), ::isdigit)) {
                    limit = static_cast<std::size_t>(std::stoul(args[0]));
                } else {
                    room = args[0];
                }
            } else if (args.size() >= 2) {
                room = args[0];
                limit = static_cast<std::size_t>(std::stoul(args[1]));
            }
            if (!chat::is_valid_room(room)) {
                send_line(session, "error: invalid room");
                return true;
            }
            const auto records = store_.room_history(room, limit);
            send_line(session, "history #" + room + " (" + std::to_string(records.size()) + " rows)");
            for (const auto& record : records) {
                send_line(session, "#" + room + "[" + std::to_string(record.index) + "] " + record.timestamp + " " + record.sender + ": " + record.message);
            }
            return true;
        }

        if (command == "verify") {
            const std::string room = rest.empty() ? session->room : rest;
            if (!chat::is_valid_room(room)) {
                send_line(session, "error: invalid room");
                return true;
            }
            const auto report = store_.verify_room(room);
            send_line(session,
                std::string(report.ok ? "ok: " : "alert: ") + "#" + room + " " + report.detail +
                " (" + std::to_string(report.records_checked) + " records)");
            return true;
        }

        if (command == "rooms") {
            auto rooms = store_.list_rooms();
            std::set<std::string> unique_rooms(rooms.begin(), rooms.end());
            {
                std::scoped_lock lock(sessions_mutex_);
                for (const auto& other : sessions_) {
                    if (other->alive && !other->user.empty()) {
                        unique_rooms.insert(other->room);
                    }
                }
            }
            std::ostringstream out;
            out << "rooms:";
            for (const auto& room : unique_rooms) {
                out << " #" << room;
            }
            send_line(session, out.str());
            return true;
        }

        if (command == "who") {
            std::ostringstream out;
            out << "online in #" << session->room << ":";
            {
                std::scoped_lock lock(sessions_mutex_);
                for (const auto& other : sessions_) {
                    if (other->alive && other->room == session->room && !other->user.empty()) {
                        out << " " << other->user;
                    }
                }
            }
            send_line(session, out.str());
            return true;
        }

        send_line(session, "error: unknown command. Try /help");
        return true;
    }

    void broadcast(
        const std::string& room,
        const std::string& message,
        const std::shared_ptr<ClientSession>& except) {
        std::vector<std::shared_ptr<ClientSession>> targets;
        {
            std::scoped_lock lock(sessions_mutex_);
            for (const auto& session : sessions_) {
                if (session->alive && session != except && session->room == room && !session->user.empty()) {
                    targets.push_back(session);
                }
            }
        }
        for (const auto& target : targets) {
            send_line(target, message);
        }
    }

    std::size_t deliver_dm(const std::string& to, const std::string& message) {
        std::vector<std::shared_ptr<ClientSession>> targets;
        {
            std::scoped_lock lock(sessions_mutex_);
            for (const auto& session : sessions_) {
                if (session->alive && session->user == to) {
                    targets.push_back(session);
                }
            }
        }
        for (const auto& target : targets) {
            send_line(target, message);
        }
        return targets.size();
    }

    void remove_session(const std::shared_ptr<ClientSession>& target) {
        std::scoped_lock lock(sessions_mutex_);
        sessions_.erase(
            std::remove_if(sessions_.begin(), sessions_.end(), [&](const auto& session) {
                return session == target;
            }),
            sessions_.end());
    }
};

}  // namespace

int main(int argc, char** argv) {
    signal(SIGPIPE, SIG_IGN);
    const int port = argc > 1 ? std::stoi(argv[1]) : 5555;
    const std::string cert = argc > 2 ? argv[2] : "certs/server.crt";
    const std::string key = argc > 3 ? argv[3] : "certs/server.key";
    const std::string data = argc > 4 ? argv[4] : "data";

    try {
        ChatServer server(port, cert, key, data);
        server.run();
    } catch (const std::exception& error) {
        std::cerr << "server error: " << error.what() << std::endl;
        return 1;
    }
}
