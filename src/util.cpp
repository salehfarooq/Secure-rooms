#include "chat/util.hpp"

#include <algorithm>
#include <chrono>
#include <cctype>
#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace chat {

std::string trim(const std::string& value) {
    auto first = std::find_if_not(value.begin(), value.end(), [](unsigned char ch) {
        return std::isspace(ch);
    });
    auto last = std::find_if_not(value.rbegin(), value.rend(), [](unsigned char ch) {
        return std::isspace(ch);
    }).base();
    if (first >= last) {
        return "";
    }
    return std::string(first, last);
}

std::vector<std::string> split_ws(const std::string& value, std::size_t max_parts) {
    std::vector<std::string> parts;
    std::istringstream input(value);
    std::string part;
    while (input >> part) {
        parts.push_back(part);
        if (max_parts > 0 && parts.size() + 1 == max_parts) {
            std::string rest;
            std::getline(input, rest);
            rest = trim(rest);
            if (!rest.empty()) {
                parts.push_back(rest);
            }
            break;
        }
    }
    return parts;
}

std::pair<std::string, std::string> split_once(const std::string& value, char delimiter) {
    const auto pos = value.find(delimiter);
    if (pos == std::string::npos) {
        return {value, ""};
    }
    return {value.substr(0, pos), value.substr(pos + 1)};
}

bool starts_with(const std::string& value, const std::string& prefix) {
    return value.rfind(prefix, 0) == 0;
}

std::string now_iso8601() {
    const auto now = std::chrono::system_clock::now();
    const auto time = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &time);
#else
    gmtime_r(&time, &tm);
#endif
    std::ostringstream out;
    out << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    return out.str();
}

void ensure_directory(const std::filesystem::path& path) {
    std::filesystem::create_directories(path);
}

bool is_valid_username(const std::string& value) {
    if (value.size() < 3 || value.size() > 32) {
        return false;
    }
    return std::all_of(value.begin(), value.end(), [](unsigned char ch) {
        return std::isalnum(ch) || ch == '_';
    });
}

bool is_valid_room(const std::string& value) {
    if (value.empty() || value.size() > 32) {
        return false;
    }
    return std::all_of(value.begin(), value.end(), [](unsigned char ch) {
        return std::isalnum(ch) || ch == '_' || ch == '-';
    });
}

std::string sanitize_filename(const std::string& value) {
    std::string output;
    output.reserve(value.size());
    for (const unsigned char ch : value) {
        if (std::isalnum(ch) || ch == '_' || ch == '-') {
            output.push_back(static_cast<char>(ch));
        } else {
            output.push_back('_');
        }
    }
    return output;
}

std::string escape_field(const std::string& value) {
    std::ostringstream out;
    for (const unsigned char ch : value) {
        if (ch == '%' || ch == '|' || ch == '\n' || ch == '\r') {
            out << '%' << std::uppercase << std::hex << std::setw(2) << std::setfill('0')
                << static_cast<int>(ch) << std::nouppercase << std::dec;
        } else {
            out << static_cast<char>(ch);
        }
    }
    return out.str();
}

std::string unescape_field(const std::string& value) {
    std::string output;
    output.reserve(value.size());
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (value[i] == '%' && i + 2 < value.size()) {
            const std::string hex = value.substr(i + 1, 2);
            char* end = nullptr;
            const long decoded = std::strtol(hex.c_str(), &end, 16);
            if (end && *end == '\0') {
                output.push_back(static_cast<char>(decoded));
                i += 2;
                continue;
            }
        }
        output.push_back(value[i]);
    }
    return output;
}

std::vector<std::string> split_pipe(const std::string& value) {
    std::vector<std::string> parts;
    std::string current;
    for (const char ch : value) {
        if (ch == '|') {
            parts.push_back(current);
            current.clear();
        } else {
            current.push_back(ch);
        }
    }
    parts.push_back(current);
    return parts;
}

std::string hex_encode(const std::vector<std::uint8_t>& bytes) {
    std::ostringstream out;
    for (const auto byte : bytes) {
        out << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(byte);
    }
    return out.str();
}

std::vector<std::uint8_t> hex_decode(const std::string& hex) {
    if (hex.size() % 2 != 0) {
        throw std::invalid_argument("hex string has odd length");
    }
    std::vector<std::uint8_t> bytes;
    bytes.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const std::string pair = hex.substr(i, 2);
        char* end = nullptr;
        const long value = std::strtol(pair.c_str(), &end, 16);
        if (!end || *end != '\0') {
            throw std::invalid_argument("invalid hex byte");
        }
        bytes.push_back(static_cast<std::uint8_t>(value));
    }
    return bytes;
}

}  // namespace chat
