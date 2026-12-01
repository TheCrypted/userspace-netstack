#pragma once

#include <port_bindings.hpp>
#include <packet_utils.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>

namespace netstack {

class UDPHandler {
public:
    using Binding = std::pair<uint16_t, ApplicationHandler *>;
    static constexpr Protocol protocol = Protocol::Udp;
    static constexpr int header_len{8};

    UDPHandler() = default;
    UDPHandler(const std::vector<Binding> &init_bindings) : d_ports(init_bindings) {};
    UDPHandler(std::vector<Binding> &&init_bindings) : d_ports(std::move(init_bindings)) {};
    ~UDPHandler() = default;

    UDPHandler(const UDPHandler &other) = delete;
    UDPHandler &operator=(const UDPHandler &other) = delete;
    UDPHandler(UDPHandler &&other) = delete;
    UDPHandler &operator=(UDPHandler &&other) = delete;

    std::optional<size_t> reply(std::span<std::byte> buffer, size_t request_len,
                                const IPV4Header &ip_header);

private:
    struct UdpHeader {
        std::uint16_t sourceP;
        std::uint16_t destP;
        std::uint16_t packet_length;
        std::uint16_t checksum;
    };

    PortBinding d_ports;

    // IP addresses use the numeric representation returned by read_32().
    UdpHeader parse_header(std::span<std::byte> packet, std::uint32_t sIP, std::uint32_t dIP);

    void populate_reply_header(std::span<std::byte> buffer, const UdpHeader &req_header,
                               const IPV4Header &ip_header, size_t payload_len);
};

} // namespace netstack
