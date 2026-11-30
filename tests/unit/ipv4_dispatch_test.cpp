#include "icmp.hpp"
#include "ipv4.hpp"
#include "packet_utils.hpp"

#include <algorithm>
#include <array>
#include <stdexcept>
#include <gtest/gtest.h>

namespace netstack::test {
namespace {
constexpr std::array request{
    std::byte{0x45}, std::byte{0x00}, std::byte{0x00}, std::byte{0x1f}, std::byte{0x12},
    std::byte{0x34}, std::byte{0x40}, std::byte{0x00}, std::byte{0x40}, std::byte{0x01},
    std::byte{0x14}, std::byte{0xa8}, std::byte{0x0a}, std::byte{0x00}, std::byte{0x00},
    std::byte{0x01}, std::byte{0x0a}, std::byte{0x00}, std::byte{0x00}, std::byte{0x02},
    std::byte{0x08}, std::byte{0x00}, std::byte{0xf2}, std::byte{0xa4}, std::byte{0x12},
    std::byte{0x34}, std::byte{0x56}, std::byte{0x78}, std::byte{0xde}, std::byte{0xad},
    std::byte{0xbe},
};

std::array<std::byte, 64> request_buffer() {
    std::array<std::byte, 64> buffer;
    buffer.fill(std::byte{0xff});
    std::copy(request.begin(), request.end(), buffer.begin());
    return buffer;
}

void set_protocol(std::span<std::byte> buffer, std::uint8_t protocol) {
    write_8(buffer.subspan(9, 1), protocol);
    write_16(buffer.subspan(10, 2), 0);
    write_16(buffer.subspan(10, 2), internet_checksum(buffer.first(20)));
}

template <Protocol Id> struct RecordingHandler {
    static constexpr Protocol protocol = Id;

    RecordingHandler() = default;
    RecordingHandler(const RecordingHandler &) = delete;
    RecordingHandler &operator=(const RecordingHandler &) = delete;
    RecordingHandler(RecordingHandler &&) = delete;
    RecordingHandler &operator=(RecordingHandler &&) = delete;

    std::size_t calls{};
    std::span<std::byte> received_payload{};
    std::optional<std::size_t> response{};

    std::optional<std::size_t> reply(std::span<std::byte> payload, std::size_t request_length,
                                     const IPV4Header &) {
        ++calls;
        received_payload = payload.first(request_length);
        return response;
    }
};
} // namespace

TEST(IPv4DispatchTest, CreatesCompleteEchoReplyWithoutIncludingSpareCapacity) {
    auto buffer = request_buffer();
    ICMPHandler handler;
    IPV4 packet{buffer, request.size()};

    const auto length = packet.reply(handler);

    ASSERT_TRUE(length.has_value());
    ASSERT_EQ(*length, request.size());
    const auto reply = std::span{buffer}.first(*length);
    EXPECT_EQ(read_16(reply.subspan(2, 2)), *length);
    EXPECT_EQ(read_32(reply.subspan(12, 4)), 0x0a000002u);
    EXPECT_EQ(read_32(reply.subspan(16, 4)), 0x0a000001u);
    EXPECT_EQ(internet_checksum(reply.first(20)), 0u);
    EXPECT_EQ(reply[20], std::byte{0x00});
    EXPECT_EQ(read_16(reply.subspan(22, 2)), 0xfaa4u);
    EXPECT_EQ(internet_checksum(reply.subspan(20)), 0u);
    for (std::size_t i = 24; i < request.size(); ++i)
        EXPECT_EQ(buffer[i], request[i]);
    for (std::size_t i = request.size(); i < buffer.size(); ++i)
        EXPECT_EQ(buffer[i], std::byte{0xff});
}

TEST(IPv4DispatchTest, SelectsMatchingPersistentHandlerByReference) {
    auto buffer = request_buffer();
    set_protocol(buffer, static_cast<std::uint8_t>(Protocol::Udp));
    RecordingHandler<Protocol::Icmp> icmp;
    RecordingHandler<Protocol::Udp> udp;
    udp.response = request.size() - 20;
    IPV4 packet{buffer, request.size()};

    const auto length = packet.reply(icmp, udp);

    ASSERT_TRUE(length.has_value());
    EXPECT_EQ(*length, request.size());
    EXPECT_EQ(icmp.calls, 0u);
    EXPECT_EQ(udp.calls, 1u);
    EXPECT_EQ(udp.received_payload.data(), buffer.data() + 20);
    EXPECT_EQ(udp.received_payload.size(), request.size() - 20);
}

TEST(IPv4DispatchTest, StopsAtMatchingHandlerEvenWhenItReturnsNoReply) {
    auto buffer = request_buffer();
    const auto original = buffer;
    RecordingHandler<Protocol::Icmp> first;
    RecordingHandler<Protocol::Icmp> second;
    second.response = request.size() - 20;
    IPV4 packet{buffer, request.size()};

    EXPECT_FALSE(packet.reply(first, second).has_value());
    EXPECT_EQ(first.calls, 1u);
    EXPECT_EQ(second.calls, 0u);
    EXPECT_EQ(buffer, original);
}

TEST(IPv4DispatchTest, LeavesUnmatchedPacketUnchanged) {
    auto buffer = request_buffer();
    set_protocol(buffer, 253);
    const auto original = buffer;
    RecordingHandler<Protocol::Icmp> handler;
    IPV4 packet{buffer, request.size()};

    EXPECT_FALSE(packet.reply(handler).has_value());
    EXPECT_EQ(handler.calls, 0u);
    EXPECT_EQ(buffer, original);
}

TEST(IPv4DispatchTest, ValidatesReceivedLengthRatherThanBufferCapacity) {
    auto buffer = request_buffer();

    EXPECT_THROW((IPV4{buffer, request.size() - 1}), std::invalid_argument);
    EXPECT_THROW((IPV4{buffer, buffer.size() + 1}), std::invalid_argument);
}

TEST(IPv4DispatchTest, RejectsReplyLengthBeyondAvailableCapacity) {
    auto buffer = request_buffer();
    const auto original = buffer;
    RecordingHandler<Protocol::Icmp> handler;
    handler.response = buffer.size();
    IPV4 packet{buffer, request.size()};

    EXPECT_THROW(packet.reply(handler), std::invalid_argument);
    EXPECT_EQ(buffer, original);
}

} // namespace netstack::test
