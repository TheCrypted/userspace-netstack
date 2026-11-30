#include <ipv4.hpp>

#include <packet_utils.hpp>

#include <limits>

namespace netstack {
namespace {
constexpr std::uint8_t default_ttl = 64;
} // namespace

IPV4::IPV4(std::span<std::byte> buffer, size_t request_len)
    : d_request_header(parse_header(buffer, request_len)),
      d_request_payload_len(d_request_header.tot_length - header_size()), d_buffer(buffer) {}

size_t IPV4::header_size() const noexcept {
    return static_cast<std::size_t>(d_request_header.ihl) * 4;
}

std::span<std::byte> IPV4::payload() {
    return d_buffer.subspan(header_size(), d_request_payload_len);
}

IPV4Header IPV4::parse_header(std::span<const std::byte> packet, size_t request_len) {
    if (request_len > packet.size())
        throw std::invalid_argument("IPv4 received length exceeds buffer size");
    packet = packet.first(request_len);

    if (packet.size() < 20) {
        throw std::invalid_argument("IPv4 packet is shorter than the minimum header size");
    }
    const uint8_t version = std::to_integer<std::uint8_t>(packet[0] >> 4);
    const uint8_t ihl = std::to_integer<std::uint8_t>(packet[0] & std::byte{0x0f});
    if (ihl < 5) {
        throw std::invalid_argument("IPv4 Header has IHL below 5");
    }

    const auto header_length = static_cast<std::size_t>(ihl) * 4;
    if (header_length > packet.size()) {
        throw std::invalid_argument("IPv4 header length exceeds received packet size");
    }

    const uint8_t tos = read_8(packet.subspan(1, 1));
    const uint16_t tot_length = read_16(packet.subspan(2, 2));
    if (tot_length < header_length) {
        throw std::invalid_argument("IPv4 total length is smaller than header length");
    }
    if (tot_length > packet.size()) {
        throw std::invalid_argument("IPv4 total length exceeds received packet size");
    }
    const uint16_t identification = read_16(packet.subspan(4, 2));

    const auto flags_and_offset = read_16(packet.subspan(6, 2));
    const uint8_t flags = static_cast<std::uint8_t>(flags_and_offset >> 13);
    const uint16_t fragment_offset = flags_and_offset & 0x1fff;

    const uint8_t ttl = read_8(packet.subspan(8, 1));
    const uint8_t protocol = read_8(packet.subspan(9, 1));
    const uint16_t checksum = read_16(packet.subspan(10, 2));
    const uint32_t source_addr = read_32(packet.subspan(12, 4));
    const uint32_t dest_addr = read_32(packet.subspan(16, 4));

    const auto header_len = static_cast<std::size_t>(ihl) * 4;
    if (internet_checksum(packet.first(header_len)) != 0)
        throw std::invalid_argument("Provided packet contained invalid header");

    return IPV4Header{version,         ihl, tos,      tot_length, identification, flags,
                      fragment_offset, ttl, protocol, checksum,   source_addr,    dest_addr};
}

void IPV4::populate_reply_header(size_t payload_size) {
    const auto header_len = header_size();
    if (payload_size > d_buffer.size() - header_len ||
        payload_size > std::numeric_limits<std::uint16_t>::max() - header_len)
        throw std::invalid_argument("IPv4 reply length exceeds packet capacity");

    write_16(d_buffer.subspan(2, 2), static_cast<std::uint16_t>(header_len + payload_size));
    write_8(d_buffer.subspan(8, 1), default_ttl);
    write_32(d_buffer.subspan(12, 4), d_request_header.dest_addr);
    write_32(d_buffer.subspan(16, 4), d_request_header.source_addr);

    write_16(d_buffer.subspan(10, 2), 0);
    write_16(d_buffer.subspan(10, 2), internet_checksum(d_buffer.first(header_len)));
}

// void IPV4::create_reply_payload() {
//     if (packet.size() < 20 || packet.size() > std::numeric_limits<std::uint16_t>::max())
//         throw std::invalid_argument("Invalid IPv4 reply packet size");
//
//     request_header.tot_length = static_cast<std::uint16_t>(packet.size());
//     std::swap(request_header.source_addr, request_header.dest_addr);
//     create_header(packet, request_header);
// }
//
// void IPV4::create_reply_payload(std::span<const std::byte> payload) {
//     // Check if the buffer size we have available can store the payload
//     if (payload.size() > d_buffer.size() - d_request_header.ihl)
//         throw std::invalid_argument("Reply buffer incorrect size for payload");
//
//     create_reply_in_place(buffer.first(header_size + payload.size()), request_header);
//     std::copy(payload.begin(), payload.end(), buffer.begin() + header_size);
// }

} // namespace netstack
