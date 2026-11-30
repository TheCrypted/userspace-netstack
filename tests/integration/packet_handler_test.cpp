#include <gtest/gtest.h>

#include <icmp.hpp>
#include <ipv4.hpp>
#include <packet_utils.hpp>

#include <array>
#include <cstddef>
#include <span>

namespace netstack::test {

void check_range_equality(std::span<const std::byte> arr1, std::span<const std::byte> arr2,
                          std::size_t start, std::size_t num) {
    ASSERT_LE(start, arr1.size());
    ASSERT_LE(start, arr2.size());
    ASSERT_LE(num, arr1.size() - start);
    ASSERT_LE(num, arr2.size() - start);
    for (size_t i = start; i < start + num; ++i) {
        EXPECT_EQ(arr1[i], arr2[i]) << "Byte offset " << i;
    }
}

// Complete IPv4 ICMP echo request from the host (10.0.0.1) to the stack (10.0.0.2).
// Multibyte fields use network byte order (most significant byte first).
constexpr std::array packet{
    // IPv4 header: 20 bytes, with no options.
    std::byte{0x45}, // Version 4 (high nibble), IHL 5 * 4 = 20 bytes (low nibble).
    std::byte{0x00}, // DSCP/ECN: default service, no congestion indication.
    std::byte{0x00},
    std::byte{0x1f}, // Total length: 31 = 20 IPv4 + 8 ICMP + 3 payload bytes.
    std::byte{0x12},
    std::byte{0x34}, // IPv4 identification: arbitrary value 0x1234.
    std::byte{0x40},
    std::byte{0x00}, // Don't Fragment flag set; fragment offset is zero.
    std::byte{0x40}, // Time to live: 64 hops.
    std::byte{0x01}, // Protocol: 1 identifies ICMP.
    std::byte{0x14},
    std::byte{0xa8}, // IPv4 checksum over these 20 header bytes only.
    std::byte{0x0a},
    std::byte{0x00},
    std::byte{0x00},
    std::byte{0x01}, // Source: 10.0.0.1.
    std::byte{0x0a},
    std::byte{0x00},
    std::byte{0x00},
    std::byte{0x02}, // Destination: 10.0.0.2.

    // ICMP echo header: 8 bytes.
    std::byte{0x08}, // Type: 8 is an echo request (a reply uses 0).
    std::byte{0x00}, // Code: 0 for an echo request.
    std::byte{0xf2},
    std::byte{0xa4}, // ICMP checksum over its header and all 3 payload bytes.
    std::byte{0x12},
    std::byte{0x34}, // Echo identifier: arbitrary value echoed in the reply.
    std::byte{0x56},
    std::byte{0x78}, // Echo sequence number: also echoed in the reply.

    // Arbitrary payload
    std::byte{0xde},
    std::byte{0xad},
    std::byte{0xbe},
};

TEST(PacketHandlerTest, HandleEchoPacketSuccess) {
    auto temp_packet = packet;
    ICMPHandler handler;
    IPV4 ip_packet{temp_packet, temp_packet.size()};
    const auto reply_length = ip_packet.reply(handler);
    ASSERT_TRUE(reply_length.has_value());
    auto reply = std::span{temp_packet}.first(*reply_length);

    // Check the length before accessing any header fields or payload bytes.
    ASSERT_EQ(reply.size(), packet.size());
    EXPECT_EQ(reply.data(), temp_packet.data()); // Reply uses the original buffer.

    // IPv4: a 20-byte header carrying ICMP, with the source and destination swapped.
    EXPECT_EQ(reply[0], std::byte{0x45}); // Version 4, IHL 5.
    EXPECT_EQ(read_16(reply.subspan(2, 2)), reply.size());
    EXPECT_EQ(reply[9], std::byte{0x01});                  // ICMP protocol.
    EXPECT_EQ(read_32(reply.subspan(12, 4)), 0x0a000002u); // Source: 10.0.0.2.
    EXPECT_EQ(read_32(reply.subspan(16, 4)), 0x0a000001u); // Destination: 10.0.0.1.
    EXPECT_EQ(internet_checksum(reply.first(20)), 0u);

    // ICMP: echo reply type/code and a valid checksum over the header plus payload.
    const auto icmp_reply = reply.subspan(20);
    EXPECT_EQ(icmp_reply[0], std::byte{0x00});             // Echo reply type.
    EXPECT_EQ(icmp_reply[1], std::byte{0x00});             // Echo reply code.
    EXPECT_EQ(read_16(icmp_reply.subspan(2, 2)), 0xfaa4u); // Known reply checksum.
    EXPECT_EQ(internet_checksum(icmp_reply), 0u);

    check_range_equality(reply, packet, 24, 2); // Preserve the echo identifier.
    check_range_equality(reply, packet, 26, 2); // Preserve the echo sequence number.
    check_range_equality(reply, packet, 28, 3); // Preserve the entire payload.
}

} // namespace netstack::test
