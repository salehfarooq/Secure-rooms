#include <arpa/inet.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>

namespace {

int connect_tcp(const std::string& host, const std::string& port) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    addrinfo* result = nullptr;
    if (getaddrinfo(host.c_str(), port.c_str(), &hints, &result) != 0) {
        throw std::runtime_error("getaddrinfo failed");
    }

    int fd = -1;
    for (addrinfo* rp = result; rp != nullptr; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) {
            continue;
        }
        if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(result);
    if (fd < 0) {
        throw std::runtime_error("connect failed");
    }
    return fd;
}

bool ssl_write_line(SSL* ssl, std::string line) {
    line.push_back('\n');
    const char* data = line.data();
    int remaining = static_cast<int>(line.size());
    while (remaining > 0) {
        const int written = SSL_write(ssl, data, remaining);
        if (written <= 0) {
            return false;
        }
        data += written;
        remaining -= written;
    }
    return true;
}

void reader_loop(SSL* ssl, std::atomic_bool& running) {
    std::string line;
    char ch = '\0';
    while (running) {
        const int read = SSL_read(ssl, &ch, 1);
        if (read <= 0) {
            running = false;
            break;
        }
        if (ch == '\n') {
            std::cout << line << std::endl;
            line.clear();
        } else if (ch != '\r') {
            line.push_back(ch);
        }
    }
}

}  // namespace

int main(int argc, char** argv) {
    signal(SIGPIPE, SIG_IGN);
    const std::string host = argc > 1 ? argv[1] : "127.0.0.1";
    const std::string port = argc > 2 ? argv[2] : "5555";

    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_ssl_algorithms();

    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        std::cerr << "failed to create TLS context" << std::endl;
        return 1;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);

    try {
        const int fd = connect_tcp(host, port);
        SSL* ssl = SSL_new(ctx);
        SSL_set_fd(ssl, fd);
        SSL_set_tlsext_host_name(ssl, host.c_str());
        if (SSL_connect(ssl) != 1) {
            ERR_print_errors_fp(stderr);
            SSL_free(ssl);
            close(fd);
            SSL_CTX_free(ctx);
            return 1;
        }

        std::atomic_bool running{true};
        std::thread reader(reader_loop, ssl, std::ref(running));

        std::string line;
        while (running && std::getline(std::cin, line)) {
            if (!ssl_write_line(ssl, line)) {
                break;
            }
            if (line == "/quit") {
                break;
            }
        }

        running = false;
        SSL_shutdown(ssl);
        if (reader.joinable()) {
            reader.join();
        }
        SSL_free(ssl);
        close(fd);
    } catch (const std::exception& error) {
        std::cerr << "client error: " << error.what() << std::endl;
        SSL_CTX_free(ctx);
        return 1;
    }

    SSL_CTX_free(ctx);
    return 0;
}
