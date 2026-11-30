#pragma once

#include <application_handler.hpp>
#include <cstdint>
#include <utility>
#include <vector>

namespace netstack {

namespace {
inline constexpr size_t init_num_ports{20};
}

class PortBinding {
public:
    using Bindings = std::vector<std::pair<uint16_t, ApplicationHandler *>>;

    PortBinding() { d_port_map.reserve(init_num_ports); };
    PortBinding(const Bindings &init_bindings);
    PortBinding(Bindings &&init_bindings) noexcept;

    // Associate a port with handler, if called on existing binding, overwrites it
    void bind_port(uint16_t port, ApplicationHandler &handler);
    // Remove handler from a port
    void unbind(uint16_t port);
    // Return pointer to handler, nullptr if nonexistent
    ApplicationHandler *get_handler(uint16_t port);

private:
    Bindings d_port_map;

    Bindings::iterator find(uint16_t port);
};

} // namespace netstack
