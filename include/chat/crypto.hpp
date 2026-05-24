#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace chat {

std::vector<std::uint8_t> random_bytes(std::size_t count);
std::string sha256_hex(const std::string& value);
std::string pbkdf2_sha256_hex(
    const std::string& password,
    const std::vector<std::uint8_t>& salt,
    int iterations,
    std::size_t output_bytes = 32);
bool constant_time_equal_hex(const std::string& lhs, const std::string& rhs);

}  // namespace chat
