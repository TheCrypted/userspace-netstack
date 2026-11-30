#include <ipv4.hpp>
#include <iostream>
#include <packet_handler.hpp>

namespace netstack {

void PacketHandler::run() {
    std::cout << "Application started || Reading stream" << std::endl;

    while (true) {
        try {
            std::size_t packet_size = d_td.read_packet(d_buffer);
            if (packet_size > 0) {
                auto packet = std::span<std::byte>{d_buffer.data(), packet_size};
                std::cout << "Received packet: " << packet_size << " bytes, IP version "
                          << std::to_integer<unsigned>(packet[0] >> 4) << std::endl;

                if (auto reply_len = handle(packet_size))
                    d_td.write_packet(std::span{d_buffer}.first(*reply_len));
            }
        } catch (const std::exception &error) {
            std::cerr << error.what() << '\n';
        }
    }
}

std::optional<size_t> PacketHandler::handle(size_t packet_size) {
    IPV4 ip_packet{d_buffer, packet_size};
    return ip_packet.reply(icmp_handler, udp_handler);
}

} // namespace netstack
