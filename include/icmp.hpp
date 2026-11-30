#ifndef NETSTACK_ICMP_HPP
#define NETSTACK_ICMP_HPP

#include <packet_utils.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace netstack {

class ICMPHandler {
public:
    static constexpr Protocol protocol = Protocol::Icmp;

    ICMPHandler() = default;
    ~ICMPHandler() = default;

    ICMPHandler(const ICMPHandler &other) = delete;
    ICMPHandler &operator=(const ICMPHandler &other) = delete;
    ICMPHandler(ICMPHandler &&other) = delete;
    ICMPHandler &operator=(ICMPHandler &&other) = delete;

    // Rewrites a complete ICMP echo request in place and returns the full message length.
    // Malformed or unsupported messages return nullopt without modifying the packet.
    std::optional<std::size_t> reply(std::span<std::byte> buffer, size_t req_payload_len, const IPV4Header &ip_header);

private:
    struct EchoHeader {
        std::uint8_t type{};
        std::uint8_t code{};
        std::uint16_t identifier{};
        std::uint16_t seq_num{};
    };

    static EchoHeader parse_header(std::span<const std::byte> packet);
    static void populate_reply_header(std::span<std::byte> packet, const EchoHeader &request);
};

} // namespace netstack

#endif // NETSTACK_ICMP_HPP
