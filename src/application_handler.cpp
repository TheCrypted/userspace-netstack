#include <packet_utils.hpp>
#include <application_handler.hpp>

#include <iostream>
#include <string_view>
#include <cctype>
#include <utility>

namespace netstack {

std::optional<size_t> SyslogHandler::handle(std::span<std::byte> buffer, size_t request_len) {
    if (request_len > buffer.size())
        throw std::invalid_argument("Syslog request length exceeds buffer size");
    auto payload = buffer.first(request_len);
    auto syslog = parse_payload(payload);
    std::cout << "Received syslog [" << syslog.pri << "]: " << syslog.hostname << std::endl;
    return std::nullopt;
}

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
    std::string procid;
    consume(procid, message);
    std::string msgid;
    consume(msgid, message);

    if (message.empty() || message.front() != ' ')
        throw std::invalid_argument("Missing syslog structured data");
    message.remove_prefix(1);
    if (message.starts_with('-')) {
        message.remove_prefix(1);
    } else if (message.starts_with('[')) {
        do {
            size_t cursor = 1;
            bool quoted = false;
            for (; cursor < message.size(); ++cursor) {
                if (quoted && message[cursor] == '\\') {
                    if (cursor + 1 == message.size())
                        throw std::invalid_argument("Unterminated syslog structured data");
                    ++cursor;
                } else if (message[cursor] == '"') {
                    quoted = !quoted;
                } else if (!quoted && message[cursor] == ']') {
                    break;
                }
            }
            if (cursor == message.size())
                throw std::invalid_argument("Unterminated syslog structured data");
            message.remove_prefix(cursor + 1);
        } while (message.starts_with('['));
    } else {
        throw std::invalid_argument("Invalid syslog structured data");
    }
    if (!message.empty()) {
        if (message.front() != ' ')
            throw std::invalid_argument("Missing syslog message separator");
        message.remove_prefix(1);
    }
    std::string msg{message};

    return {
        .pri = std::move(pri),
        .version = version,
        .timestamp = timestamp,
        .hostname = std::move(hostname),
        .appname = std::move(appname),
        .procid = std::move(procid),
        .msgid = std::move(msgid),
        .msg = std::move(msg),
    };
}

void SyslogHandler::parse_pri_version(std::string &pri, size_t &version, std::string_view &buffer) {
    std::string str;
    size_t cursor{0};
    while (cursor < buffer.size() && std::isspace(static_cast<unsigned char>(buffer[cursor])))
        ++cursor;
    if (cursor == buffer.size() || buffer[cursor] != '<')
        throw std::invalid_argument("PRI incorrectly formatted. Expected \'<\'");
    while (cursor < buffer.size() && buffer[cursor] != '>') {
        str += buffer[cursor];
        ++cursor;
    }

    if (cursor == buffer.size())
        throw std::invalid_argument("PRI incorrectly formatted. Expected '>'");
    str += buffer[cursor];
    buffer.remove_prefix(cursor + 1);
    pri = std::move(str);
    consume(version, buffer);
}

} // namespace netstack
