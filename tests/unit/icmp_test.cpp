#include <icmp.hpp>
#include <packet_utils.hpp>

#include <array>
#include <cstddef>
#include <gtest/gtest.h>

namespace netstack::test {
namespace {
// Echo request with identifier 0x1234, sequence 0x5678, and odd-length payload.
constexpr std::array echo_request{
    std::byte{0x08}, std::byte{0x00}, std::byte{0xf2}, std::byte{0xa4},
    std::byte{0x12}, std::byte{0x34}, std::byte{0x56}, std::byte{0x78},
    std::byte{0xde}, std::byte{0xad}, std::byte{0xbe},
};

class IcmpTest : public ::testing::Test {
protected:
    ICMPHandler handler;
    IPV4Header ip_header{};
};
} // namespace

TEST_F(IcmpTest, RepliesInPlaceAndPreservesIdentifierSequenceAndPayload) {
    auto packet = echo_request;
    auto expected = echo_request;
    expected[0] = std::byte{0x00}; // Echo reply.
    expected[2] = std::byte{0xfa}; // Reply checksum: 0xfaa4.
    expected[3] = std::byte{0xa4};

    const auto length = handler.reply(packet, packet.size(), ip_header);

    ASSERT_TRUE(length.has_value());
    EXPECT_EQ(*length, packet.size()); // Includes the eight-byte ICMP header.
    EXPECT_EQ(packet, expected);
    EXPECT_EQ(internet_checksum(packet), 0u);
}

TEST_F(IcmpTest, RejectsEveryTruncatedHeaderWithoutModification) {
    for (std::size_t length = 0; length < 8; ++length) {
        SCOPED_TRACE(length);
        auto packet = echo_request;
        EXPECT_FALSE(handler.reply(std::span{packet}.first(length), length, ip_header).has_value());
        EXPECT_EQ(packet, echo_request);
    }
}

TEST_F(IcmpTest, RejectsCorruptPayloadWithoutModification) {
    auto packet = echo_request;
    packet.back() = std::byte{0xbf};
    const auto original = packet;

    EXPECT_FALSE(handler.reply(packet, packet.size(), ip_header).has_value());
    EXPECT_EQ(packet, original);
}

TEST_F(IcmpTest, RejectsNonEchoRequestWithoutModification) {
    auto packet = echo_request;
    packet[0] = std::byte{0x00}; // An echo reply is not an echo request.
    packet[2] = std::byte{0xfa}; // Keep the input checksum valid.
    const auto original = packet;

    EXPECT_FALSE(handler.reply(packet, packet.size(), ip_header).has_value());
    EXPECT_EQ(packet, original);
}

TEST_F(IcmpTest, RejectsNonzeroEchoCodeWithoutModification) {
    auto packet = echo_request;
    packet[1] = std::byte{0x01};
    auto bytes = std::span{packet};
    write_16(bytes.subspan(2, 2), 0);
    write_16(bytes.subspan(2, 2), internet_checksum(bytes));
    const auto original = packet;

    EXPECT_FALSE(handler.reply(packet, packet.size(), ip_header).has_value());
    EXPECT_EQ(packet, original);
}

TEST_F(IcmpTest, RepliesToRequestWithEmptyPayload) {
    std::array packet{
        std::byte{0x08}, std::byte{0x00}, std::byte{0x8f}, std::byte{0x53},
        std::byte{0x12}, std::byte{0x34}, std::byte{0x56}, std::byte{0x78},
    };
    auto expected = packet;
    expected[0] = std::byte{0x00};
    expected[2] = std::byte{0x97}; // Known reply checksum: 0x9753.

    const auto length = handler.reply(packet, packet.size(), ip_header);

    ASSERT_TRUE(length.has_value());
    EXPECT_EQ(*length, 8u);
    EXPECT_EQ(packet, expected);
    EXPECT_EQ(internet_checksum(packet), 0u);
}

TEST_F(IcmpTest, RepliesToRequestWithEvenLengthPayload) {
    std::array packet{
        std::byte{0x08}, std::byte{0x00}, std::byte{0xb0}, std::byte{0xa5}, std::byte{0x12},
        std::byte{0x34}, std::byte{0x56}, std::byte{0x78}, std::byte{0xde}, std::byte{0xad},
    };
    auto expected = packet;
    expected[0] = std::byte{0x00};
    expected[2] = std::byte{0xb8}; // Known reply checksum: 0xb8a5.

    const auto length = handler.reply(packet, packet.size(), ip_header);

    ASSERT_TRUE(length.has_value());
    EXPECT_EQ(*length, packet.size());
    EXPECT_EQ(packet, expected);
    EXPECT_EQ(internet_checksum(packet), 0u);
}

TEST_F(IcmpTest, ReusesHandlerAcrossRequestsWithDifferentHeaders) {
    auto first = echo_request;
    auto second = echo_request;
    auto bytes = std::span{second};
    write_16(bytes.subspan(4, 2), 0xabcd);
    write_16(bytes.subspan(6, 2), 0x0102);
    write_16(bytes.subspan(2, 2), 0);
    write_16(bytes.subspan(2, 2), internet_checksum(bytes));

    ASSERT_TRUE(handler.reply(first, first.size(), ip_header).has_value());
    ASSERT_TRUE(handler.reply(second, second.size(), ip_header).has_value());

    EXPECT_EQ(read_16(std::span{first}.subspan(4, 2)), 0x1234u);
    EXPECT_EQ(read_16(std::span{first}.subspan(6, 2)), 0x5678u);
    EXPECT_EQ(read_16(bytes.subspan(4, 2)), 0xabcdu);
    EXPECT_EQ(read_16(bytes.subspan(6, 2)), 0x0102u);
    EXPECT_EQ(internet_checksum(first), 0u);
    EXPECT_EQ(internet_checksum(second), 0u);
    for (std::size_t i = 8; i < second.size(); ++i)
        EXPECT_EQ(second[i], echo_request[i]);
}

} // namespace netstack::test
