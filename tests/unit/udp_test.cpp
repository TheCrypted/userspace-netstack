#include <gtest/gtest.h>

#include <udp.hpp>

#include <array>
#include <cstddef>
#include <vector>

namespace netstack::test {
namespace {
constexpr std::uint32_t source_ip = 0xc0a80102;      // 192.168.1.2.
constexpr std::uint32_t destination_ip = 0x0a000002; // 10.0.0.2.

// Ports 54321 -> 9000, length 11, checksum 0xa023 including the pseudo-header.
// An odd-length payload also exercises the checksum's implicit zero padding.
constexpr std::array datagram{
    std::byte{0xd4}, std::byte{0x31}, std::byte{0x23}, std::byte{0x28},
    std::byte{0x00}, std::byte{0x0b}, std::byte{0xa0}, std::byte{0x23},
    std::byte{0xde}, std::byte{0xad}, std::byte{0xbe},
};

class UdpTest : public ::testing::Test {
protected:
    netstack::EchoHandler echo_handler;
    UDPHandler handler{
        std::vector<netstack::UDPHandler::Binding>{{9000, &echo_handler}}};

    IPV4Header ip_context{
        .version = 4,
        .ihl = 5,
        .tos = 0,
        .tot_length = 20 + datagram.size(),
        .identification = 0,
        .flags = 0,
        .fragment_offset = 0,
        .ttl = 64,
        .protocol = static_cast<std::uint8_t>(Protocol::Udp),
        .checksum = 0xaf22,
        .source_addr = source_ip,
        .dest_addr = destination_ip,
    };
};
} // namespace

TEST_F(UdpTest, ThrowsOnSmallHeader) {
    auto packet = datagram;
    auto truncated = std::span{packet}.first(4);

    EXPECT_THROW(handler.reply(truncated, truncated.size(), ip_context), std::invalid_argument);
}

TEST_F(UdpTest, ThrowsOnSmallLength) {
    auto packet = datagram;
    packet[4] = std::byte{0x00};
    packet[5] = std::byte{0x02}; // Declared length is below the eight-byte header size.

    EXPECT_THROW(handler.reply(packet, packet.size(), ip_context), std::invalid_argument);
}

TEST_F(UdpTest, ThrowsOnInvalidChecksum) {
    auto packet = datagram;
    packet.back() = std::byte{0xbf}; // Corrupt the payload without updating its checksum.

    EXPECT_THROW(handler.reply(packet, packet.size(), ip_context), std::runtime_error);
}

TEST_F(UdpTest, RepliesCorrectEchoLen) {
    auto packet = datagram;
    const auto reply = handler.reply(packet, packet.size(), ip_context);

    EXPECT_EQ(reply, datagram.size());

    uint16_t rSourceP = read_16(std::span{packet}.subspan(0, 2));
    uint16_t rDestP = read_16(std::span{packet}.subspan(2, 2));
    // Check if the reply switches the source and dest ports
    EXPECT_EQ(rDestP, 54321u);
    EXPECT_EQ(rSourceP, 9000u);
    // EXPECT_EQ(header.length, 11u);
    // EXPECT_EQ(header.checksum, 0xa023u);
    // EXPECT_EQ(packet, datagram); // Parsing must not change the input bytes.
}

} // namespace netstack::test
