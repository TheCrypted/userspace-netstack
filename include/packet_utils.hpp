#ifndef NETSTACK_PACKET_UTILS_HPP
#define NETSTACK_PACKET_UTILS_HPP

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

namespace netstack {

inline constexpr std::size_t max_ipv4_packet_size = 65'535;
inline constexpr std::string tun_name{"tun0"};

struct IPV4Header {
    std::uint8_t version{};
    std::uint8_t ihl{}; // In 32-bit words.
    std::uint8_t tos{};
    std::uint16_t tot_length{}; // In bytes
    std::uint16_t identification{};
    std::uint8_t flags{};
    std::uint16_t fragment_offset{}; // In eight-byte units.
    std::uint8_t ttl{};
    std::uint8_t protocol{};
    std::uint16_t checksum{};
    std::uint32_t source_addr{};
    std::uint32_t dest_addr{};
};

enum class Protocol : std::uint8_t { Icmp = 1, Tcp = 6, Udp = 17 };

template <typename HeaderType> struct Packet {
    HeaderType header{};
    std::span<std::byte> data;
};

constexpr std::uint8_t read_8(std::span<const std::byte> byte_arr) {
    if (byte_arr.size() != 1) {
        throw std::invalid_argument("read_8() received incompatible byte array");
    }

    return std::to_integer<std::uint8_t>(byte_arr[0]);
}

constexpr std::uint16_t read_16(std::span<const std::byte> byte_arr) {
    if (byte_arr.size() != 2) {
        throw std::invalid_argument("read_16() received incompatible byte array");
    }

    std::uint16_t res = 0;
    res += std::to_integer<unsigned>(byte_arr[0]) << 8;
    res |= std::to_integer<unsigned>(byte_arr[1]);

    return res;
}

constexpr std::uint32_t read_32(std::span<const std::byte> byte_arr) {
    if (byte_arr.size() != 4) {
        throw std::invalid_argument("read_32() received incompatible byte array");
    }

    return static_cast<std::uint32_t>((std::to_integer<unsigned>(byte_arr[0]) << 24) |
                                      (std::to_integer<unsigned>(byte_arr[1]) << 16) |
                                      (std::to_integer<unsigned>(byte_arr[2]) << 8) |
                                      std::to_integer<unsigned>(byte_arr[3]));
}

constexpr void write_8(std::span<std::byte> byte_arr, std::uint8_t value) {
    if (byte_arr.size() != 1) {
        throw std::invalid_argument("write_8() received incompatible byte array");
    }

    byte_arr[0] = static_cast<std::byte>(value);
}

constexpr void write_16(std::span<std::byte> byte_arr, std::uint16_t value) {
    if (byte_arr.size() != 2) {
        throw std::invalid_argument("write_16() received incompatible byte array");
    }

    byte_arr[0] = static_cast<std::byte>((value >> 8) & 0xff);
    byte_arr[1] = static_cast<std::byte>(value & 0xff);
}

constexpr void write_32(std::span<std::byte> byte_arr, std::uint32_t value) {
    if (byte_arr.size() != 4) {
        throw std::invalid_argument("write_32() received incompatible byte array");
    }

    byte_arr[0] = static_cast<std::byte>((value >> 24) & 0xff);
    byte_arr[1] = static_cast<std::byte>((value >> 16) & 0xff);
    byte_arr[2] = static_cast<std::byte>((value >> 8) & 0xff);
    byte_arr[3] = static_cast<std::byte>(value & 0xff);
}

std::uint16_t internet_checksum(std::span<const std::byte> packet);

// Checksum the complete UDP datagram and its IPv4 pseudo-header.
// IP addresses use the numeric representation returned by read_32().
// For generation, zero the checksum field first; for validation, a valid
// checksummed datagram returns zero. Encode a generated zero as 0xffff on the wire.
std::uint16_t udp_checksum(std::span<const std::byte> packet, std::uint32_t sIP,
                           std::uint32_t dIP);

void consume(std::string& res, std::string_view& buffer);
void consume(size_t& res, std::string_view& buffer);

// Consume one RFC 5424 timestamp, skipping leading whitespace and leaving the
// following separator in buffer. Convert the supplied offset to UTC and discard
// fractional seconds. No string copies are made. Throws std::invalid_argument
// for malformed/missing timestamps or NILVALUE (-), which sys_seconds cannot
// represent; on failure, both res and buffer remain unchanged.
void consume(std::chrono::sys_seconds& res, std::string_view& buffer);

} // namespace netstack

#endif // NETSTACK_PACKET_UTILS_HPP
