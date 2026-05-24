#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

namespace chat {

std::string trim(const std::string& value);
std::vector<std::string> split_ws(const std::string& value, std::size_t max_parts = 0);
std::pair<std::string, std::string> split_once(const std::string& value, char delimiter);
bool starts_with(const std::string& value, const std::string& prefix);

std::string now_iso8601();
void ensure_directory(const std::filesystem::path& path);

bool is_valid_username(const std::string& value);
bool is_valid_room(const std::string& value);
std::string sanitize_filename(const std::string& value);

std::string escape_field(const std::string& value);
std::string unescape_field(const std::string& value);
std::vector<std::string> split_pipe(const std::string& value);

std::string hex_encode(const std::vector<std::uint8_t>& bytes);
std::vector<std::uint8_t> hex_decode(const std::string& hex);

}  // namespace chat
