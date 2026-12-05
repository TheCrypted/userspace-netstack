#include <port_bindings.hpp>
#include <algorithm>

namespace netstack {

PortBinding::PortBinding(const Bindings &init_bindings) : d_port_map(init_bindings) {
    std::sort(d_port_map.begin(), d_port_map.end(),
              [](const auto &lhs, const auto &rhs) { return lhs.first < rhs.first; });
}

PortBinding::PortBinding(Bindings &&init_bindings) noexcept
    : d_port_map(std::move(init_bindings)) {
    std::sort(d_port_map.begin(), d_port_map.end(),
              [](const auto &lhs, const auto &rhs) { return lhs.first < rhs.first; });
}

void PortBinding::bind_port(uint16_t port, ApplicationHandler &handler) {
    auto it = find(port);

    if (it != d_port_map.end() && (it->first == port || it->second == nullptr))
        it->second = &handler;
    else
        d_port_map.insert(it, {port, &handler});
}

void PortBinding::unbind(uint16_t port) {
    auto it = find(port);

    if (it != d_port_map.end() && it->first == port)
        d_port_map.erase(it);
}

ApplicationHandler *PortBinding::get_handler(uint16_t port) {
    auto it = find(port);

    if (it != d_port_map.end() && it->first == port)
        return it->second;
    return nullptr;
}

PortBinding::Bindings::iterator PortBinding::find(uint16_t port) {
    return std::lower_bound(
        d_port_map.begin(), d_port_map.end(), port,
        [](const auto &entry, uint16_t target) { return entry.first < target; });
}
} // namespace netstack
