#pragma once

#include <chrono>
#include <cstddef>
#include <optional>
#include <span>
#include <string>

namespace netstack {

class ApplicationHandler {
public:
    // request len represents the portion of buffer that has the request
    // return the size of the buffer containing the reply payload
    virtual std::optional<size_t> handle(std::span<std::byte> buffer, size_t request_len) = 0;
};

class EchoHandler : public ApplicationHandler {
public:
    std::optional<size_t> handle(std::span<std::byte> buffer, size_t request_len) override {
        return request_len;
    }
};

class SyslogHandler : public ApplicationHandler {
public:
    struct Syslog {
        std::string pri;
        size_t version{};
        std::chrono::sys_seconds timestamp{};
        std::string hostname;
        std::string appname;
        std::string procid{};
        std::string msgid;
        std::string msg;
    };

    std::optional<size_t> handle(std::span<std::byte> buffer, size_t request_len) override;

private:
    Syslog parse_payload(std::span<std::byte> payload);

    void parse_pri_version(std::string& pri, size_t& version, std::string_view& buffer);
};

} // namespace netstack
