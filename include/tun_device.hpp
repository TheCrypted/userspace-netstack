#ifndef NETSTACK_TUN_DEVICE_HPP
#define NETSTACK_TUN_DEVICE_HPP

#include <unique_fd.hpp>
#include <tun_syscalls.hpp>

#include <cstddef>
#include <span>
#include <string>

namespace netstack {

inline constexpr char tun_path[] = "/dev/net/tun";

class TunDevice {
public:
    explicit TunDevice(const std::string &name, const TunSyscalls &syscaller);
    std::size_t read_packet(std::span<std::byte> buffer) const;
    std::size_t write_packet(std::span<const std::byte> packet) const;

private:
    std::string name;
    UniqueFd tun_fd;
    const TunSyscalls &_syscaller;
};

} // namespace netstack

#endif // NETSTACK_TUN_DEVICE_HPP
