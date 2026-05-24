#pragma once

#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace chat {

struct RoomRecord {
    std::uint64_t index{};
    std::string timestamp;
    std::string sender;
    std::string previous_hash;
    std::string hash;
    std::string message;
};

struct VerificationReport {
    bool ok{};
    std::size_t records_checked{};
    std::string detail;
};

class Store {
public:
    explicit Store(std::filesystem::path root);

    bool register_user(const std::string& username, const std::string& password, std::string& detail);
    bool verify_user(const std::string& username, const std::string& password);

    RoomRecord append_room_message(
        const std::string& room,
        const std::string& sender,
        const std::string& message);
    std::vector<RoomRecord> room_history(const std::string& room, std::size_t limit);
    VerificationReport verify_room(const std::string& room);
    std::vector<std::string> list_rooms();

    void append_dm(const std::string& from, const std::string& to, const std::string& message);

private:
    std::filesystem::path root_;
    std::filesystem::path users_file_;
    std::filesystem::path rooms_dir_;
    std::filesystem::path dm_dir_;
    mutable std::mutex mutex_;

    void initialize();
    std::filesystem::path room_path(const std::string& room) const;
    static std::optional<RoomRecord> parse_room_record(const std::string& line);
    static std::string compute_record_hash(
        std::uint64_t index,
        const std::string& timestamp,
        const std::string& room,
        const std::string& sender,
        const std::string& previous_hash,
        const std::string& message);
};

}  // namespace chat
