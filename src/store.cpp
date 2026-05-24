#include "chat/store.hpp"

#include "chat/crypto.hpp"
#include "chat/util.hpp"

#include <fstream>
#include <sstream>
#include <stdexcept>

namespace chat {

namespace {
constexpr int kPasswordIterations = 150000;
constexpr std::size_t kSaltBytes = 16;
const std::string kGenesisHash(64, '0');
}

Store::Store(std::filesystem::path root)
    : root_(std::move(root)),
      users_file_(root_ / "users.db"),
      rooms_dir_(root_ / "rooms"),
      dm_dir_(root_ / "dm") {
    initialize();
}

void Store::initialize() {
    ensure_directory(root_);
    ensure_directory(rooms_dir_);
    ensure_directory(dm_dir_);
    std::ofstream users(users_file_, std::ios::app);
}

bool Store::register_user(const std::string& username, const std::string& password, std::string& detail) {
    std::scoped_lock lock(mutex_);
    if (!is_valid_username(username)) {
        detail = "username must be 3-32 chars: letters, numbers, underscore";
        return false;
    }
    if (password.size() < 6) {
        detail = "password must be at least 6 characters";
        return false;
    }

    std::ifstream existing(users_file_);
    std::string line;
    while (std::getline(existing, line)) {
        auto parts = split_pipe(line);
        if (!parts.empty() && parts[0] == username) {
            detail = "user already exists";
            return false;
        }
    }

    const auto salt = random_bytes(kSaltBytes);
    const auto hash = pbkdf2_sha256_hex(password, salt, kPasswordIterations);
    std::ofstream users(users_file_, std::ios::app);
    users << username << '|' << kPasswordIterations << '|' << hex_encode(salt) << '|' << hash << '\n';
    detail = "registered";
    return true;
}

bool Store::verify_user(const std::string& username, const std::string& password) {
    std::scoped_lock lock(mutex_);
    std::ifstream users(users_file_);
    std::string line;
    while (std::getline(users, line)) {
        const auto parts = split_pipe(line);
        if (parts.size() != 4 || parts[0] != username) {
            continue;
        }
        const int iterations = std::stoi(parts[1]);
        const auto salt = hex_decode(parts[2]);
        const auto candidate = pbkdf2_sha256_hex(password, salt, iterations);
        return constant_time_equal_hex(candidate, parts[3]);
    }
    return false;
}

std::filesystem::path Store::room_path(const std::string& room) const {
    return rooms_dir_ / (sanitize_filename(room) + ".log");
}

std::string Store::compute_record_hash(
    std::uint64_t index,
    const std::string& timestamp,
    const std::string& room,
    const std::string& sender,
    const std::string& previous_hash,
    const std::string& message) {
    std::ostringstream input;
    input << index << '|' << timestamp << '|' << room << '|' << sender << '|'
          << previous_hash << '|' << message;
    return sha256_hex(input.str());
}

std::optional<RoomRecord> Store::parse_room_record(const std::string& line) {
    const auto parts = split_pipe(line);
    if (parts.size() != 6) {
        return std::nullopt;
    }
    RoomRecord record;
    record.index = static_cast<std::uint64_t>(std::stoull(parts[0]));
    record.timestamp = parts[1];
    record.sender = unescape_field(parts[2]);
    record.previous_hash = parts[3];
    record.hash = parts[4];
    record.message = unescape_field(parts[5]);
    return record;
}

RoomRecord Store::append_room_message(
    const std::string& room,
    const std::string& sender,
    const std::string& message) {
    if (!is_valid_room(room)) {
        throw std::invalid_argument("invalid room name");
    }
    std::scoped_lock lock(mutex_);
    const auto path = room_path(room);

    std::uint64_t next_index = 1;
    std::string previous_hash = kGenesisHash;
    std::ifstream input(path);
    std::string line;
    while (std::getline(input, line)) {
        if (auto record = parse_room_record(line)) {
            next_index = record->index + 1;
            previous_hash = record->hash;
        }
    }

    RoomRecord record;
    record.index = next_index;
    record.timestamp = now_iso8601();
    record.sender = sender;
    record.previous_hash = previous_hash;
    record.message = message;
    record.hash = compute_record_hash(record.index, record.timestamp, room, sender, previous_hash, message);

    std::ofstream output(path, std::ios::app);
    output << record.index << '|' << record.timestamp << '|' << escape_field(record.sender) << '|'
           << record.previous_hash << '|' << record.hash << '|' << escape_field(record.message) << '\n';
    return record;
}

std::vector<RoomRecord> Store::room_history(const std::string& room, std::size_t limit) {
    std::scoped_lock lock(mutex_);
    std::vector<RoomRecord> records;
    std::ifstream input(room_path(room));
    std::string line;
    while (std::getline(input, line)) {
        if (auto record = parse_room_record(line)) {
            records.push_back(*record);
        }
    }
    if (limit > 0 && records.size() > limit) {
        records.erase(records.begin(), records.end() - static_cast<std::ptrdiff_t>(limit));
    }
    return records;
}

VerificationReport Store::verify_room(const std::string& room) {
    std::scoped_lock lock(mutex_);
    std::ifstream input(room_path(room));
    if (!input.good()) {
        return {true, 0, "no room history yet"};
    }

    std::string expected_previous = kGenesisHash;
    std::uint64_t expected_index = 1;
    std::size_t checked = 0;
    std::string line;
    while (std::getline(input, line)) {
        const auto parsed = parse_room_record(line);
        if (!parsed) {
            return {false, checked, "malformed ledger row"};
        }
        const auto& record = *parsed;
        if (record.index != expected_index) {
            return {false, checked, "non-sequential message index"};
        }
        if (record.previous_hash != expected_previous) {
            return {false, checked, "previous hash mismatch at message " + std::to_string(record.index)};
        }
        const auto recomputed = compute_record_hash(
            record.index, record.timestamp, room, record.sender, record.previous_hash, record.message);
        if (!constant_time_equal_hex(recomputed, record.hash)) {
            return {false, checked, "content hash mismatch at message " + std::to_string(record.index)};
        }
        expected_previous = record.hash;
        ++expected_index;
        ++checked;
    }
    return {true, checked, "ledger verified"};
}

std::vector<std::string> Store::list_rooms() {
    std::scoped_lock lock(mutex_);
    std::vector<std::string> rooms;
    for (const auto& entry : std::filesystem::directory_iterator(rooms_dir_)) {
        if (entry.is_regular_file() && entry.path().extension() == ".log") {
            rooms.push_back(entry.path().stem().string());
        }
    }
    return rooms;
}

void Store::append_dm(const std::string& from, const std::string& to, const std::string& message) {
    std::scoped_lock lock(mutex_);
    const auto path = dm_dir_ / (sanitize_filename(to) + ".log");
    std::ofstream output(path, std::ios::app);
    output << now_iso8601() << '|' << escape_field(from) << '|' << escape_field(message) << '\n';
}

}  // namespace chat
