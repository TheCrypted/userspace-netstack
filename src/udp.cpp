#include <iostream>
#include <udp.hpp>

#include <packet_utils.hpp>

#include <stdexcept>

namespace netstack {

namespace {
std::uint16_t udp_checksum(std::span<const std::byte> packet, std::uint32_t sIP,
                           std::uint32_t dIP) {
    std::uint32_t acc = static_cast<std::uint16_t>(~internet_checksum(packet));

    acc += sIP >> 16;
    acc += sIP & 0xffff;
    acc += dIP >> 16;
    acc += dIP & 0xffff;
    acc += 0x0011;
    acc += static_cast<std::uint16_t>(packet.size());

    while (acc >> 16)
        acc = (acc & 0xffff) + (acc >> 16);

    return static_cast<std::uint16_t>(~acc);
}
} // namespace

std::optional<size_t> UDPHandler::reply(std::span<std::byte> buffer, size_t request_len,
                                        const IPV4Header &ip_header) {
    auto packet = buffer.first(request_len);
    auto header = parse_header(packet, ip_header.source_addr, ip_header.dest_addr);

    auto handler = d_ports.get_handler(header.destP);
    if (handler == nullptr)
        return std::nullopt;

    if (request_len > buffer.size()) {
        throw std::invalid_argument("UDPHandler received buffer smaller than request length");
    }

    size_t reply_size = handler->handle(buffer.subspan(header_len), header.packet_length - header_len);

    populate_reply_header(buffer, header, ip_header, header.packet_length - header_len);

    return header_len + reply_size;
}

UDPHandler::UdpHeader UDPHandler::parse_header(std::span<std::byte> packet, std::uint32_t sIP,
                                               std::uint32_t dIP) {
    if (packet.size() < 8)
        throw std::invalid_argument("UDP packet is shorter than its header");

    std::uint16_t sourceP = read_16(packet.subspan(0, 2));
    std::uint16_t destP = read_16(packet.subspan(2, 2));
    std::uint16_t length = read_16(packet.subspan(4, 2));
    std::uint16_t checksum = read_16(packet.subspan(6, 2));

    if (length < 8 || length > packet.size())
        throw std::invalid_argument("Invalid UDP packet length");

    if (checksum != 0 && udp_checksum(packet.first(length), sIP, dIP) != 0)
        throw std::runtime_error("Received invalid checksum from udp packet");

    return {sourceP, destP, length, checksum};
}

void UDPHandler::populate_reply_header(std::span<std::byte> buffer, const UdpHeader &req_header,
                                       const IPV4Header& ip_header, size_t payload_len) {
    if (buffer.size() < header_len)
        throw std::invalid_argument(
            "Asked to populate reply header with a buffer smaller than minimum size");

    write_16(buffer.subspan(0, 2), req_header.destP);
    write_16(buffer.subspan(2, 2), req_header.sourceP);
    write_16(buffer.subspan(4, 2), header_len + payload_len);
    write_16(buffer.subspan(6, 2), 0);
    auto checksum = udp_checksum(buffer.first(header_len + payload_len), ip_header.source_addr, ip_header.dest_addr);
    write_16(buffer.subspan(6, 2), checksum == 0 ? 0xffff : checksum);
}
} // namespace netstack
