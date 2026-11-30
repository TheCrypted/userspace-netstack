#pragma once

#include <cstddef>
#include <span>

namespace netstack {

class ApplicationHandler {
public:
    // request len represents the portion of buffer that has the request
    // return the size of the buffer containing the reply payload
    virtual size_t handle(std::span<std::byte> buffer, size_t request_len) = 0;
};

class EchoHandler : public ApplicationHandler {
public:
    size_t handle(std::span<std::byte> buffer, size_t request_len) override {
        return request_len;
    }
};

} // namespace netstack
