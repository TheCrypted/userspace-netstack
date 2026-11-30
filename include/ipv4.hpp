#ifndef NETSTACK_IPV4_HPP
#define NETSTACK_IPV4_HPP

#include <packet_utils.hpp>

#include <cstddef>
#include <span>
#include <concepts>
#include <optional>

namespace netstack {

template <class T>
concept ProtocolHandler =
    requires(T &handler, std::span<std::byte> packet, size_t req_payload_len,
             const IPV4Header &ip_header) {
        { T::protocol } -> std::convertible_to<Protocol>;
        { handler.reply(packet, req_payload_len, ip_header) } -> std::same_as<std::optional<size_t>>;
    };

class IPV4 {
public:
    IPV4(std::span<std::byte> packet, size_t request_len);
    ~IPV4() = default;

    // Delete copying or moving
    IPV4(const IPV4 &other) = delete;
    IPV4 &operator=(const IPV4 &other) = delete;
    IPV4(IPV4 &&other) = delete;
    IPV4 &operator=(IPV4 &&other) = delete;

    template <ProtocolHandler... Handlers>
    std::optional<size_t> reply(Handlers &...handlers) {
        const auto protocol = static_cast<Protocol>(d_request_header.protocol);

        // pass the dispatch the entire buffer without the header allowing it to write a reply
        const auto reply_len = dispatch(protocol, d_buffer.subspan(header_size()),
                                        d_request_payload_len, d_request_header, handlers...);
        if (!reply_len)
            return std::nullopt;

        populate_reply_header(*reply_len);
        return header_size() + *reply_len;
    }

private:
    const IPV4Header d_request_header;
    const size_t d_request_payload_len;
    std::span<std::byte> d_buffer;

    // Header size in bytes
    size_t header_size() const noexcept;
    // Get the request payload (assumes we have not replied)
    std::span<std::byte> payload();

    static IPV4Header parse_header(std::span<const std::byte> packet, size_t request_len);

    void populate_reply_header(size_t payload_size);

    // req_payload_len is the size of the request contained within the ipv4 packet (excluding header) 
    template <ProtocolHandler... Handlers>
    std::optional<size_t> dispatch(Protocol protocol, std::span<std::byte> packet, size_t req_payload_len,
                                   const IPV4Header &header, Handlers &...handlers) {
        std::optional<size_t> result{};
        (void)((protocol == Handlers::protocol &&
                (result = handlers.reply(packet, req_payload_len, header), true)) ||
               ...);

        return result;
    }

    // void create_reply_payload();
    // void create_reply_payload(std::span<const std::byte> payload);
};

} // namespace netstack

#endif // NETSTACK_IPV4_HPP
