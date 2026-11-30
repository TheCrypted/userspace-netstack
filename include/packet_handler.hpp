#ifndef NETSTACK_PACKET_HANDLER_HPP
#define NETSTACK_PACKET_HANDLER_HPP

#include <icmp.hpp>
#include <packet_utils.hpp>
#include <udp.hpp>
#include <tun_device.hpp>
#include <tun_syscalls.hpp>

#include <array>
#include <cstddef>
#include <utility>
#include <vector>

namespace netstack {

class PacketHandler {
public:
    PacketHandler(const LinuxTunSyscalls &syscalls,
                  std::vector<UDPHandler::Binding> udp_bindings = {})
        : udp_handler(std::move(udp_bindings)), d_syscalls(syscalls),
          d_td(tun_name, d_syscalls) {};
    ~PacketHandler() = default;

    void run();

private:
    // processes the packet and puts reply in buffer
    // return signals whether we have something to write
    std::optional<size_t> handle(size_t packet_size);

    ICMPHandler icmp_handler{};
    UDPHandler udp_handler;

    const LinuxTunSyscalls &d_syscalls;
    TunDevice d_td;
    std::array<std::byte, max_ipv4_packet_size> d_buffer{};
};

} // namespace netstack

#endif // NETSTACK_PACKET_HANDLER_HPP
