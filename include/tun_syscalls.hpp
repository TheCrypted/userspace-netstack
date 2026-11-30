#ifndef NETSTACK_TUN_SYSCALLS_HPP
#define NETSTACK_TUN_SYSCALLS_HPP

#include <cstddef>
#include <linux/if.h>
#include <span>
#include <sys/types.h>

namespace netstack {

class TunSyscalls {
public:
    virtual ~TunSyscalls() = default;

    virtual int open_device() const = 0;
    virtual int close(int fd) const noexcept = 0;
    virtual int attach(int fd, ifreq &request) const = 0;
    virtual ssize_t read(int fd, std::span<std::byte> buffer) const = 0;
    virtual ssize_t write(int fd, std::span<const std::byte> packet) const = 0;
};

class LinuxTunSyscalls final : public TunSyscalls {
public:
    int open_device() const override;
    int close(int fd) const noexcept override;
    int attach(int fd, ifreq &request) const override;
    ssize_t read(int fd, std::span<std::byte> buffer) const override;
    ssize_t write(int fd, std::span<const std::byte> packet) const override;
};

} // namespace netstack

#endif // NETSTACK_TUN_SYSCALLS_HPP
