#include <packet_utils.hpp>
#include <application_handler.hpp>
#include <string_view>
#include <cctype>
#include <utility>

namespace netstack {

std::optional<size_t> SyslogHandler::handle(std::span<std::byte> buffer, size_t request_len) {}

SyslogHandler::Syslog SyslogHandler::parse_payload(std::span<std::byte> payload) {
    auto chars = reinterpret_cast<const char *>(payload.data());
    std::string_view message{chars, payload.size()};

    std::string pri;
    size_t version;
    parse_pri_version(pri, version, message);
    std::chrono::sys_seconds timestamp;
    consume(timestamp, message);
    std::string hostname;
    consume(hostname, message);
    std::string appname;
    consume(appname, message);
    size_t procid;
    consume(procid, message);
    std::string msgid;
    consume(msgid, message);
    std::string msg;
    consume(msg, message);

    return {
        .pri = std::move(pri),
        .version = version,
        .timestamp = timestamp,
        .hostname = std::move(hostname),
        .appname = std::move(appname),
        .procid = procid,
        .msgid = std::move(msgid),
        .msg = std::move(msg),
    };
}

void parse_pri_version(std::string &pri, size_t &version, std::string_view &buffer) {
    std::string str;
    int cursor{0};
    while (cursor < buffer.size() && buffer[cursor] != '>') {
        str += buffer[cursor];
    }
    buffer.remove_prefix(cursor);
    pri = std::move(str);
    consume(version, buffer);
}

} // namespace netstack
