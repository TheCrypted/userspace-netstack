#include <icmp.hpp>
#include <packet_utils.hpp>

#include <stdexcept>

namespace netstack {
namespace {
constexpr std::size_t echo_header_size = 8;
constexpr std::uint8_t echo_request_type = 8;
constexpr std::uint8_t echo_reply_type = 0;
} // namespace

std::optional<std::size_t> ICMPHandler::reply(std::span<std::byte> buffer, size_t request_len,
                                              const IPV4Header &) {
    try {
        if (request_len > buffer.size())
            return std::nullopt;
        auto packet = buffer.first(request_len);
        const auto request = parse_header(packet);
        if (request.type != echo_request_type || request.code != 0)
            return std::nullopt;

        // Echo replies preserve the existing payload; only the header needs rewriting.
        populate_reply_header(packet, request);
        return request_len;
    } catch (const std::invalid_argument &) {
        return std::nullopt;
    }
}

ICMPHandler::EchoHeader ICMPHandler::parse_header(std::span<const std::byte> packet) {
    if (packet.size() < echo_header_size)
        throw std::invalid_argument("ICMP packet is shorter than the minimum header size");

    if (internet_checksum(packet) != 0)
        throw std::invalid_argument("ICMP message failed checksum");

    return {read_8(packet.subspan(0, 1)), read_8(packet.subspan(1, 1)),
            read_16(packet.subspan(4, 2)), read_16(packet.subspan(6, 2))};
}

void ICMPHandler::populate_reply_header(std::span<std::byte> packet, const EchoHeader &request) {
    write_8(packet.subspan(0, 1), echo_reply_type);
    write_8(packet.subspan(1, 1), 0);
    write_16(packet.subspan(2, 2), 0);
    write_16(packet.subspan(4, 2), request.identifier);
    write_16(packet.subspan(6, 2), request.seq_num);
    write_16(packet.subspan(2, 2), internet_checksum(packet));
}

} // namespace netstack
