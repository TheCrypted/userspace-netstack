#include <gtest/gtest.h>

#include <udp.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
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

// Supply independently calculated checksums rather than generating test inputs
// with the same checksum implementation that the handler uses.
std::vector<std::byte> make_datagram(std::span<const std::byte> payload, std::uint16_t checksum) {
    std::vector<std::byte> packet(datagram.begin(), datagram.begin() + UDPHandler::header_len);
    packet.insert(packet.end(), payload.begin(), payload.end());
    write_16(std::span{packet}.subspan(4, 2), static_cast<std::uint16_t>(packet.size()));
    write_16(std::span{packet}.subspan(6, 2), checksum);
    return packet;
}

class FixedReplyHandler : public ApplicationHandler {
public:
    explicit FixedReplyHandler(std::size_t size) : reply_size(size) {}

    std::optional<std::size_t> handle(std::span<std::byte> buffer,
                                      std::size_t request_len) override {
        ++calls;
        received_buffer = buffer;
        received_length = request_len;
        return reply_size;
    }

    std::size_t reply_size;
    std::size_t calls{};
    std::span<std::byte> received_buffer{};
    std::size_t received_length{};
};

class UdpTest : public ::testing::Test {
protected:
    netstack::EchoHandler echo_handler;
    UDPHandler handler{std::vector<netstack::UDPHandler::Binding>{{9000, &echo_handler}}};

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
    for (std::size_t length = 0; length < UDPHandler::header_len; ++length) {
        SCOPED_TRACE(length);
        auto packet = datagram;
        const auto original = packet;
        auto truncated = std::span{packet}.first(length);

        EXPECT_THROW(handler.reply(truncated, truncated.size(), ip_context), std::invalid_argument);
        EXPECT_EQ(packet, original);
    }
}

TEST_F(UdpTest, ThrowsOnSmallLength) {
    for (std::uint16_t length = 0; length < UDPHandler::header_len; ++length) {
        SCOPED_TRACE(length);
        auto packet = datagram;
        write_16(std::span{packet}.subspan(4, 2), length);
        const auto original = packet;

        EXPECT_THROW(handler.reply(packet, packet.size(), ip_context), std::invalid_argument);
        EXPECT_EQ(packet, original);
    }
}

TEST_F(UdpTest, RejectsRequestLengthBeyondBuffer) {
    auto packet = datagram;

    EXPECT_THROW(handler.reply(packet, packet.size() + 1, ip_context), std::invalid_argument);
    EXPECT_EQ(packet, datagram);
}

TEST_F(UdpTest, RejectsDeclaredLengthBeyondReceivedDatagram) {
    auto packet = datagram;
    write_16(std::span{packet}.subspan(4, 2), packet.size() + 1);
    const auto original = packet;

    EXPECT_THROW(handler.reply(packet, packet.size(), ip_context), std::invalid_argument);
    EXPECT_EQ(packet, original);
}

TEST_F(UdpTest, RejectsTruncatedDatagramDespiteSpareBufferCapacity) {
    std::array<std::byte, 64> buffer{};
    std::copy(datagram.begin(), datagram.end(), buffer.begin());
    const auto original = buffer;
    FixedReplyHandler application{0};
    UDPHandler udp{std::vector<UDPHandler::Binding>{{9000, &application}}};

    // The full datagram fits in storage, but its last byte was not received.
    EXPECT_THROW(udp.reply(buffer, datagram.size() - 1, ip_context), std::invalid_argument);
    EXPECT_EQ(application.calls, 0u);
    EXPECT_EQ(buffer, original);
}

TEST_F(UdpTest, RepliesToHeaderOnlyDatagram) {
    auto packet = make_datagram({}, 0x3cd8);
    ip_context.tot_length = 20 + packet.size();

    const auto reply = handler.reply(packet, packet.size(), ip_context);

    ASSERT_TRUE(reply.has_value());
    EXPECT_EQ(*reply, 8u);
    EXPECT_EQ(read_16(std::span{packet}.subspan(4, 2)), 8u);
    EXPECT_EQ(read_16(std::span{packet}.subspan(6, 2)), 0x3cd8u);
}

TEST_F(UdpTest, ExcludesTrailingBytesFromChecksumAndApplicationRequest) {
    std::array<std::byte, 64> buffer;
    buffer.fill(std::byte{0xff});
    std::copy(datagram.begin(), datagram.end(), buffer.begin());
    FixedReplyHandler application{3};
    UDPHandler udp{std::vector<UDPHandler::Binding>{{9000, &application}}};

    // Five extra received bytes are outside the declared UDP length. The rest
    // of the buffer is spare capacity; neither belongs to the request payload.
    const auto request_len = datagram.size() + 5;
    ip_context.tot_length = 20 + request_len;
    const auto reply = udp.reply(buffer, request_len, ip_context);

    ASSERT_TRUE(reply.has_value());
    EXPECT_EQ(*reply, datagram.size());
    EXPECT_EQ(application.calls, 1u);
    EXPECT_EQ(application.received_length, 3u);
    EXPECT_EQ(application.received_buffer.data(), buffer.data() + UDPHandler::header_len);
    EXPECT_EQ(application.received_buffer.size(), buffer.size() - UDPHandler::header_len);
    EXPECT_TRUE(std::equal(datagram.begin() + UDPHandler::header_len, datagram.end(),
                           application.received_buffer.begin()));
    EXPECT_EQ(read_16(std::span{buffer}.subspan(6, 2)), 0xa023u);
    for (std::size_t i = datagram.size(); i < buffer.size(); ++i)
        EXPECT_EQ(buffer[i], std::byte{0xff}) << "Byte offset " << i;
}

TEST_F(UdpTest, ThrowsOnInvalidChecksum) {
    auto packet = datagram;
    packet.back() = std::byte{0xbf}; // Corrupt the payload without updating its checksum.

    EXPECT_THROW(handler.reply(packet, packet.size(), ip_context), std::runtime_error);
}

TEST_F(UdpTest, AcceptsOmittedChecksumAndGeneratesReplyChecksum) {
    auto packet = datagram;
    write_16(std::span{packet}.subspan(6, 2), 0);

    const auto reply = handler.reply(packet, packet.size(), ip_context);

    ASSERT_TRUE(reply.has_value());
    EXPECT_EQ(*reply, datagram.size());
    EXPECT_EQ(read_16(std::span{packet}.subspan(6, 2)), 0xa023u);
}

TEST_F(UdpTest, RejectsChecksumForChangedSourceAddress) {
    auto packet = datagram;
    ip_context.source_addr ^= 1;

    EXPECT_THROW(handler.reply(packet, packet.size(), ip_context), std::runtime_error);
    EXPECT_EQ(packet, datagram);
}

TEST_F(UdpTest, RejectsChecksumForChangedDestinationAddress) {
    auto packet = datagram;
    ip_context.dest_addr ^= 1;

    EXPECT_THROW(handler.reply(packet, packet.size(), ip_context), std::runtime_error);
    EXPECT_EQ(packet, datagram);
}

TEST_F(UdpTest, RepliesToEvenLengthPayloadWithKnownChecksum) {
    constexpr std::array payload{std::byte{0xde}, std::byte{0xad}, std::byte{0xbe},
                                 std::byte{0xef}};
    auto packet = make_datagram(payload, 0x9f32);
    ip_context.tot_length = 20 + packet.size();

    const auto reply = handler.reply(packet, packet.size(), ip_context);

    ASSERT_TRUE(reply.has_value());
    EXPECT_EQ(*reply, 12u);
    EXPECT_EQ(read_16(std::span{packet}.subspan(4, 2)), 12u);
    EXPECT_EQ(read_16(std::span{packet}.subspan(6, 2)), 0x9f32u);
    EXPECT_TRUE(
        std::equal(payload.begin(), payload.end(), packet.begin() + UDPHandler::header_len));
}

TEST_F(UdpTest, EncodesComputedZeroChecksumAsAllOnes) {
    // With this payload the pseudo-header and UDP datagram sum to 0xffff.
    constexpr std::array payload{std::byte{0x3c}, std::byte{0xd4}};
    auto packet = make_datagram(payload, 0xffff);
    ip_context.tot_length = 20 + packet.size();

    const auto reply = handler.reply(packet, packet.size(), ip_context);

    ASSERT_TRUE(reply.has_value());
    EXPECT_EQ(*reply, 10u);
    EXPECT_EQ(read_16(std::span{packet}.subspan(6, 2)), 0xffffu);
    EXPECT_TRUE(
        std::equal(payload.begin(), payload.end(), packet.begin() + UDPHandler::header_len));
    write_16(std::span{packet}.subspan(6, 2), 0);
    EXPECT_EQ(udp_checksum(packet, destination_ip, source_ip), 0u);
}

TEST_F(UdpTest, RejectsReplyOneByteBeyondAvailableBuffer) {
    std::array<std::byte, 64> buffer{};
    std::copy(datagram.begin(), datagram.end(), buffer.begin());
    const auto original = buffer;
    FixedReplyHandler application{buffer.size() - UDPHandler::header_len + 1};
    UDPHandler udp{std::vector<UDPHandler::Binding>{{9000, &application}}};

    EXPECT_THROW(udp.reply(buffer, datagram.size(), ip_context), std::invalid_argument);
    EXPECT_EQ(application.calls, 1u);
    EXPECT_EQ(buffer, original);
}

TEST_F(UdpTest, RejectsReplyOneByteBeyondIPv4PacketLimit) {
    for (const std::uint8_t ihl : {5, 6, 15}) {
        SCOPED_TRACE(static_cast<unsigned>(ihl));
        ip_context.ihl = ihl;
        ip_context.tot_length = ihl * 4 + datagram.size();
        std::vector<std::byte> buffer(max_ipv4_packet_size + 1);
        std::copy(datagram.begin(), datagram.end(), buffer.begin());
        const auto original = buffer;
        const auto max_payload = max_ipv4_packet_size - ihl * 4 - UDPHandler::header_len;
        FixedReplyHandler application{max_payload + 1};
        UDPHandler udp{std::vector<UDPHandler::Binding>{{9000, &application}}};

        ASSERT_LE(application.reply_size, buffer.size() - UDPHandler::header_len);
        EXPECT_THROW(udp.reply(buffer, datagram.size(), ip_context), std::invalid_argument);
        EXPECT_EQ(application.calls, 1u);
        EXPECT_EQ(buffer, original);
    }
}

TEST_F(UdpTest, DropsUnboundPort) {
    auto packet = datagram;

    std::span packet_span = packet;
    // Send to nonexistent dest port 0
    write_16(packet_span.subspan(2, 2), 0);
    write_16(packet_span.subspan(6, 2), 0);
    write_16(packet_span.subspan(6, 2),
             udp_checksum(packet_span, ip_context.source_addr, ip_context.dest_addr));

    const auto reply = handler.reply(packet_span, packet_span.size(), ip_context);
    EXPECT_EQ(std::nullopt, reply);
}

TEST_F(UdpTest, RepliesCorrectEchoLen) {
    auto packet = datagram;
    const auto reply = handler.reply(packet, packet.size(), ip_context);

    EXPECT_EQ(reply, datagram.size());

    uint16_t rSourceP = read_16(std::span{packet}.subspan(0, 2));
    uint16_t rDestP = read_16(std::span{packet}.subspan(2, 2));
    uint16_t rLength = read_16(std::span{packet}.subspan(4, 2));

    // Check if the reply switches the source and dest ports
    EXPECT_EQ(rDestP, 54321u);
    EXPECT_EQ(rSourceP, 9000u);
    EXPECT_EQ(rLength, 11);
    EXPECT_EQ(read_16(std::span{packet}.subspan(6, 2)), 0xa023u);
    EXPECT_EQ(udp_checksum(packet, destination_ip, source_ip), 0u);
    EXPECT_TRUE(std::equal(datagram.begin() + UDPHandler::header_len, datagram.end(),
                           packet.begin() + UDPHandler::header_len));
}

} // namespace netstack::test
