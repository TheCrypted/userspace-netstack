#include <array>
#include <algorithm>
#include <cstddef>
#include <stdexcept>
#include <gtest/gtest.h>

#include "ipv4.hpp"
#include "packet_utils.hpp"

namespace netstack::test {

TEST(IPv4Test, Read8ThrowsWrongSize) {
    EXPECT_THROW(netstack::read_8({}), std::invalid_argument);
}

TEST(IPv4Test, Read8Correct) {
    const std::uint8_t val = 0x12;
    std::array bytes{std::byte{0x12}};

    EXPECT_EQ(netstack::read_8(bytes), val);
}

TEST(IPv4Test, Read16ThrowsWrongSize) {
    EXPECT_THROW(netstack::read_16({}), std::invalid_argument);
}

TEST(IPv4Test, Read16Correct) {
    const std::uint16_t val = 0x1234;
    const std::array bytes{std::byte{0x12}, std::byte{0x34}};

    EXPECT_EQ(netstack::read_16(bytes), val);
}

TEST(IPv4Test, Read32ThrowsWrongSize) {
    EXPECT_THROW(netstack::read_32({}), std::invalid_argument);
}

const std::uint32_t val = 0x12345678;
TEST(IPv4Test, Read32Correct) {
    const std::array bytes{
        std::byte{0x12},
        std::byte{0x34},
        std::byte{0x56},
        std::byte{0x78},
    };

    EXPECT_EQ(netstack::read_32(bytes), val);
}
TEST(IPv4Test, Write16ThrowsWrongSize) {
    EXPECT_THROW(netstack::write_16({}, 0x1234), std::invalid_argument);
}

TEST(IPv4Test, Write16Correct) {
    std::array<std::byte, 2> bytes{};
    const std::array expected{std::byte{0x12}, std::byte{0x34}};

    netstack::write_16(bytes, 0x1234);

    EXPECT_EQ(bytes, expected);
}

TEST(IPv4Test, Write32ThrowsWrongSize) {
    EXPECT_THROW(netstack::write_32({}, 0x12345678), std::invalid_argument);
}

TEST(IPv4Test, Write32Correct) {
    std::array<std::byte, 4> bytes{};
    const std::array expected{std::byte{0x12}, std::byte{0x34}, std::byte{0x56}, std::byte{0x78}};

    netstack::write_32(bytes, 0x12345678);

    EXPECT_EQ(bytes, expected);
}

namespace {
constexpr std::array checksum_packet{
    std::byte{0x45}, std::byte{0xb8}, std::byte{0x00}, std::byte{0x14}, std::byte{0x12},
    std::byte{0x34}, std::byte{0x40}, std::byte{0x00}, std::byte{0x40}, std::byte{0xfd},
    std::byte{0x3a}, std::byte{0xca}, std::byte{0xc0}, std::byte{0x00}, std::byte{0x02},
    std::byte{0x01}, std::byte{0xc6}, std::byte{0x33}, std::byte{0x64}, std::byte{0x02}};

// Observe the parser through the metadata and request bytes delivered to a handler.
struct HeaderCaptureHandler {
    static constexpr Protocol protocol = static_cast<Protocol>(253);
    Packet<IPV4Header> packet{};

    std::optional<std::size_t> reply(std::span<std::byte> buffer, std::size_t request_length,
                                     const IPV4Header &header) {
        packet = {header, buffer.first(request_length)};
        return std::nullopt;
    }
};

Packet<IPV4Header> inspect_packet(std::span<std::byte> buffer) {
    HeaderCaptureHandler handler;
    IPV4 packet{buffer, buffer.size()};
    packet.reply(handler);
    return handler.packet;
}

// Supply transport output so existing serialization checks use IPV4::reply().
struct ReplyHandler {
    static constexpr Protocol protocol = static_cast<Protocol>(253);
    std::optional<std::span<const std::byte>> replacement_payload{};
    std::optional<std::size_t> reply_length{};

    std::optional<std::size_t> reply(std::span<std::byte> buffer, std::size_t request_length,
                                     const IPV4Header &) {
        if (replacement_payload) {
            if (replacement_payload->size() > buffer.size())
                throw std::invalid_argument("Transport reply exceeds buffer capacity");
            std::copy(replacement_payload->begin(), replacement_payload->end(), buffer.begin());
            return replacement_payload->size();
        }
        return reply_length.value_or(request_length);
    }
};

void set_packet_length(std::span<std::byte> packet, std::size_t length) {
    write_16(packet.subspan(2, 2), static_cast<std::uint16_t>(length));
    write_16(packet.subspan(10, 2), 0);
    write_16(packet.subspan(10, 2), internet_checksum(packet.first(20)));
}
} // namespace

TEST(IPv4Test, ParsesAllHeaderFields) {
    auto packet = checksum_packet;
    const auto header = inspect_packet(packet).header;

    EXPECT_EQ(header.version, 4u);
    EXPECT_EQ(header.ihl, 5u);
    EXPECT_EQ(header.tos, 0xb8u);
    EXPECT_EQ(header.tot_length, 20u);
    EXPECT_EQ(header.identification, 0x1234u);
    EXPECT_EQ(header.flags, 2u);
    EXPECT_EQ(header.fragment_offset, 0u);
    EXPECT_EQ(header.ttl, 64u);
    EXPECT_EQ(header.protocol, 253u);
    EXPECT_EQ(header.checksum, 0x3acau);
    EXPECT_EQ(header.source_addr, 0xc0000201u);
    EXPECT_EQ(header.dest_addr, 0xc6336402u);
}

TEST(IPv4Test, RejectsIhlBelowMinimum) {
    auto packet = checksum_packet;
    packet[0] = std::byte{0x44}; // IHL 4 is too short for the mandatory fields.
    packet[10] = std::byte{0x3b};

    EXPECT_THROW((IPV4{packet, packet.size()}), std::invalid_argument);
}

TEST(IPv4Test, RejectsHeaderLengthBeyondBuffer) {
    std::array<std::byte, 20> packet{};
    packet[0] = std::byte{0x46}; // IHL 6 declares a 24-byte header.
    packet[3] = std::byte{0x18};

    EXPECT_THROW((IPV4{packet, packet.size()}), std::invalid_argument);
}

TEST(IPv4Test, RejectsTotalLengthBelowHeaderLength) {
    std::array<std::byte, 20> packet{};
    packet[0] = std::byte{0x45};
    packet[3] = std::byte{0x13};

    EXPECT_THROW((IPV4{packet, packet.size()}), std::invalid_argument);
}

TEST(IPv4Test, RejectsTotalLengthBeyondBuffer) {
    std::array<std::byte, 20> packet{};
    packet[0] = std::byte{0x45};
    packet[3] = std::byte{0x15};

    EXPECT_THROW((IPV4{packet, packet.size()}), std::invalid_argument);
}

TEST(IPv4Test, ChecksumAcceptsKnownHeader) {
    auto packet = checksum_packet;
    EXPECT_NO_THROW((IPV4{packet, packet.size()}));
}

TEST(IPv4Test, ChecksumRejectsCorruption) {
    auto packet = checksum_packet;
    packet[11] = std::byte{0xcb};
    EXPECT_THROW((IPV4{packet, packet.size()}), std::invalid_argument);

    packet = checksum_packet;
    packet[8] = std::byte{0x41};
    EXPECT_THROW((IPV4{packet, packet.size()}), std::invalid_argument);
}

TEST(IPv4Test, ChecksumExcludesPayload) {
    std::array<std::byte, 21> packet{};
    std::copy(checksum_packet.begin(), checksum_packet.end(), packet.begin());
    packet[3] = std::byte{0x15};
    packet[11] = std::byte{0xc9};
    packet[20] = std::byte{0xff};

    EXPECT_NO_THROW((IPV4{packet, packet.size()}));
    packet[20] = std::byte{0x12};
    EXPECT_NO_THROW((IPV4{packet, packet.size()}));
}

TEST(IPv4Test, ChecksumFoldsRepeatedCarries) {
    std::array<std::byte, 20> packet{};
    packet[0] = packet[1] = packet[2] = packet[3] = std::byte{0xff};
    packet[5] = std::byte{0x01};
    packet[10] = std::byte{0xff};
    packet[11] = std::byte{0xfe};

    EXPECT_EQ(netstack::internet_checksum(packet), 0u);
}

TEST(IPv4Test, ParseIPV4ParsesCorrectHeaderAndData) {
    std::array<std::byte, 21> packet{};
    std::copy(checksum_packet.begin(), checksum_packet.end(), packet.begin());
    packet[3] = std::byte{0x15};
    packet[11] = std::byte{0xc9};
    packet[20] = std::byte{0xff};

    const auto ip_packet = inspect_packet(packet);
    EXPECT_EQ(ip_packet.header.tot_length, 21u);
    EXPECT_EQ(ip_packet.header.source_addr, 0xc0000201u);
    ASSERT_EQ(ip_packet.data.size(), 1u);
    EXPECT_EQ(ip_packet.data[0], packet[20]);
}

TEST(IPv4Test, CreatesKnownHeaderAndPreservesPayload) {
    std::array<std::byte, 21> buffer{};
    std::copy(checksum_packet.begin(), checksum_packet.end(), buffer.begin());
    buffer[20] = std::byte{0xab};
    set_packet_length(buffer, buffer.size());
    auto expected = checksum_packet;
    expected[3] = std::byte{0x15};
    expected[11] = std::byte{0xc9};
    std::swap_ranges(expected.begin() + 12, expected.begin() + 16, expected.begin() + 16);
    IPV4 packet{buffer, buffer.size()};
    ReplyHandler handler;

    const auto length = packet.reply(handler);

    ASSERT_TRUE(length.has_value());
    EXPECT_EQ(*length, buffer.size());
    EXPECT_TRUE(std::equal(expected.begin(), expected.end(), buffer.begin()));
    EXPECT_EQ(buffer[20], std::byte{0xab});
}

TEST(IPv4Test, CreateHeaderRejectsShortBuffer) {
    std::array<std::byte, 19> buffer{};
    const auto original = buffer;

    EXPECT_THROW((IPV4{buffer, buffer.size()}), std::invalid_argument);
    EXPECT_EQ(buffer, original);
}

TEST(IPv4Test, CreateReplyWithPayloadCopiesIntoSeparateBuffer) {
    auto request = checksum_packet;
    const auto request_header = inspect_packet(request).header;
    const std::array payload{std::byte{0xde}, std::byte{0xad}, std::byte{0xbe}};
    std::array<std::byte, 25> buffer{};
    buffer.fill(std::byte{0xff});
    std::copy(request.begin(), request.end(), buffer.begin());
    IPV4 packet{buffer, request.size()};
    ReplyHandler handler{.replacement_payload = std::span<const std::byte>{payload}};

    const auto length = packet.reply(handler);

    ASSERT_TRUE(length.has_value());
    EXPECT_EQ(*length, 23u);
    const auto reply = inspect_packet(buffer);
    EXPECT_EQ(reply.header.source_addr, request_header.dest_addr);
    EXPECT_EQ(reply.header.dest_addr, request_header.source_addr);
    EXPECT_EQ(reply.header.tot_length, 23u);
    EXPECT_EQ(internet_checksum(std::span{buffer}.first(20)), 0u);
    EXPECT_TRUE(std::equal(payload.begin(), payload.end(), reply.data.begin(), reply.data.end()));
    EXPECT_EQ(buffer[23], std::byte{0xff});
    EXPECT_EQ(buffer[24], std::byte{0xff});
    EXPECT_EQ(request_header.source_addr, 0xc0000201u);
    EXPECT_EQ(request_header.dest_addr, 0xc6336402u);
    EXPECT_EQ(request_header.tot_length, 20u);
}

TEST(IPv4Test, CreateReplyInPlacePreservesExistingPayload) {
    std::array<std::byte, 23> buffer{};
    std::copy(checksum_packet.begin(), checksum_packet.end(), buffer.begin());
    const std::array payload{std::byte{0xde}, std::byte{0xad}, std::byte{0xbe}};
    std::copy(payload.begin(), payload.end(), buffer.begin() + 20);
    set_packet_length(buffer, buffer.size());
    const auto request_header = inspect_packet(buffer).header;
    IPV4 packet{buffer, buffer.size()};
    ReplyHandler handler;

    const auto length = packet.reply(handler);

    ASSERT_TRUE(length.has_value());
    EXPECT_EQ(*length, buffer.size());
    const auto reply = inspect_packet(buffer);
    EXPECT_EQ(reply.header.source_addr, request_header.dest_addr);
    EXPECT_EQ(reply.header.dest_addr, request_header.source_addr);
    EXPECT_EQ(reply.header.tot_length, buffer.size());
    EXPECT_EQ(internet_checksum(std::span{buffer}.first(20)), 0u);
    EXPECT_TRUE(std::equal(payload.begin(), payload.end(), reply.data.begin(), reply.data.end()));
    EXPECT_EQ(request_header.source_addr, 0xc0000201u);
    EXPECT_EQ(request_header.dest_addr, 0xc6336402u);
    EXPECT_EQ(request_header.tot_length, 23u);
}

TEST(IPv4Test, CreateReplyWithPayloadRejectsInsufficientCapacity) {
    auto buffer = checksum_packet;
    const std::array payload{std::byte{0xab}};
    IPV4 packet{buffer, buffer.size()};
    ReplyHandler handler{.replacement_payload = std::span<const std::byte>{payload}};

    EXPECT_THROW(packet.reply(handler), std::invalid_argument);
    EXPECT_EQ(buffer, checksum_packet);
}

TEST(IPv4Test, CreateReplyInPlaceRejectsInvalidPacketSize) {
    std::array<std::byte, 19> short_packet{};
    const auto original = short_packet;
    EXPECT_THROW((IPV4{short_packet, short_packet.size()}), std::invalid_argument);
    EXPECT_EQ(short_packet, original);

    std::array<std::byte, 65'536> oversized_packet{};
    std::copy(checksum_packet.begin(), checksum_packet.end(), oversized_packet.begin());
    const auto original_oversized = oversized_packet;
    IPV4 packet{oversized_packet, checksum_packet.size()};
    ReplyHandler handler{.reply_length = oversized_packet.size() - 20};

    EXPECT_THROW(packet.reply(handler), std::invalid_argument);
    EXPECT_EQ(oversized_packet, original_oversized);
}

} // namespace netstack::test
