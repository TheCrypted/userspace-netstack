#include "packet_utils.hpp"

#include <charconv>
#include <cctype>

namespace netstack {

std::uint16_t internet_checksum(std::span<const std::byte> packet) {
    std::uint32_t acc = 0;

    for (std::size_t i = 0; i + 1 < packet.size(); i += 2) {
        acc += static_cast<std::uint32_t>(read_16(packet.subspan(i, 2)));
        while (acc >> 16)
            acc = (acc & 0xffff) + (acc >> 16);
    }

    if (packet.size() % 2) {
        acc += static_cast<uint16_t>(packet.back()) << 8 + 0x0000;
        while (acc >> 16)
            acc = (acc & 0xffff) + (acc >> 16);
    }

    return (~acc);
}

std::uint16_t udp_checksum(std::span<const std::byte> packet, std::uint32_t sIP,
                           std::uint32_t dIP) {
    std::uint32_t acc = static_cast<std::uint16_t>(~internet_checksum(packet));

    acc += sIP >> 16;
    acc += sIP & 0xffff;
    acc += dIP >> 16;
    acc += dIP & 0xffff;
    acc += 0x0011;
    acc += static_cast<std::uint16_t>(packet.size());

    while (acc >> 16)
        acc = (acc & 0xffff) + (acc >> 16);

    return static_cast<std::uint16_t>(~acc);
}

void consume(std::string& res, std::string_view& buffer) {
    size_t cursor{0};
    int non_wspace_seen{-1};

    while (cursor < buffer.size()) {
        if (std::isspace(buffer[cursor])) {
            if (non_wspace_seen >= 0) {
                res = buffer.substr(non_wspace_seen, cursor - non_wspace_seen);
                buffer.remove_prefix(cursor);
                return;
            }
        } else {
            if (non_wspace_seen < 0)
                non_wspace_seen = cursor;
        }
        ++cursor;
    }

    if (non_wspace_seen >= 0) {
        res = buffer.substr(non_wspace_seen, buffer.size()-non_wspace_seen);
        buffer.remove_prefix(buffer.size());
    }
}

void consume(size_t& res, std::string_view& buffer) {
    size_t cursor{0};
    int non_wspace_seen{-1};
    size_t num = 0;

    while (cursor < buffer.size()) {
        if (std::isspace(buffer[cursor])) {
            if (non_wspace_seen >= 0) {
                res = num;
                buffer.remove_prefix(cursor);
                return;
            }
        } else {
            if (non_wspace_seen < 0)
                non_wspace_seen = cursor;
            num *= 10;
            num += buffer[cursor] - '0';
        }
        ++cursor;
    }

    if (non_wspace_seen >= 0) {
        res = num;
        buffer.remove_prefix(buffer.size());
    }
}

void consume(std::chrono::sys_seconds& res, std::string_view& buffer) {
    using namespace std::chrono;

    size_t start = 0;
    while (start < buffer.size() && std::isspace(static_cast<unsigned char>(buffer[start])))
        ++start;

    size_t end = start;
    while (end < buffer.size() && !std::isspace(static_cast<unsigned char>(buffer[end])))
        ++end;

    const auto timestamp = buffer.substr(start, end - start);
    if (timestamp == "-")
        throw std::invalid_argument("Unavailable syslog timestamp cannot be stored in sys_seconds");

    if (timestamp.size() < 20 || timestamp.size() > 32 || timestamp[4] != '-' ||
        timestamp[7] != '-' || timestamp[10] != 'T' || timestamp[13] != ':' ||
        timestamp[16] != ':') {
        throw std::invalid_argument("Invalid syslog timestamp format");
    }

    const auto number = [&](size_t position, size_t length) {
        unsigned value{};
        const char* first = timestamp.data() + position;
        const char* last = first + length;
        const auto result = std::from_chars(first, last, value);
        if (result.ec != std::errc{} || result.ptr != last)
            throw std::invalid_argument("Invalid syslog timestamp number");
        return value;
    };

    const year_month_day date{year{static_cast<int>(number(0, 4))}, month{number(5, 2)},
                              day{number(8, 2)}};
    const auto hour = number(11, 2);
    const auto minute = number(14, 2);
    const auto second = number(17, 2);
    if (!date.ok() || hour > 23 || minute > 59 || second > 59)
        throw std::invalid_argument("Invalid syslog timestamp date or time");

    size_t cursor = 19;
    if (timestamp[cursor] == '.') {
        const size_t fraction_start = ++cursor;
        while (cursor < timestamp.size() && timestamp[cursor] >= '0' && timestamp[cursor] <= '9')
            ++cursor;
        const auto digits = cursor - fraction_start;
        if (digits == 0 || digits > 6)
            throw std::invalid_argument("Syslog timestamp fraction must contain 1 to 6 digits");
    }

    int offset_minutes = 0;
    if (cursor < timestamp.size() && timestamp[cursor] == 'Z') {
        if (cursor + 1 != timestamp.size())
            throw std::invalid_argument("Trailing data in syslog timestamp");
    } else if (timestamp.size() - cursor == 6 &&
               (timestamp[cursor] == '+' || timestamp[cursor] == '-') &&
               timestamp[cursor + 3] == ':') {
        const auto offset_hour = number(cursor + 1, 2);
        const auto offset_minute = number(cursor + 4, 2);
        if (offset_hour > 23 || offset_minute > 59)
            throw std::invalid_argument("Invalid syslog timestamp offset");
        offset_minutes = static_cast<int>(offset_hour * 60 + offset_minute);
        if (timestamp[cursor] == '-')
            offset_minutes = -offset_minutes;
    } else {
        throw std::invalid_argument("Invalid syslog timestamp timezone");
    }

    // sys_seconds deliberately drops the validated fractional part. Subtract
    // the supplied offset to obtain UTC, independently of the host timezone.
    res = sys_days{date} + hours{hour} + minutes{minute} + seconds{second} - minutes{offset_minutes};
    buffer.remove_prefix(end);
}

} // namespace netstack
