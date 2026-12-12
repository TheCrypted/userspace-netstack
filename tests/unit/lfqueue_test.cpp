#include <lfqueue.hpp>
#include <gtest/gtest.h>
#include <array>
#include <chrono>
#include <numeric>
#include <thread>
#include <vector>

namespace netstack::test {
// =============== BASIC UNIT ===================== //
TEST(LFQueueTest, PushAndPop) {
    Queue<int, 32> q;
    q.push(20);
    int res;
    auto success = q.pop(res);
    ASSERT_EQ(res, 20);
    ASSERT_TRUE(success);
}

TEST(LFQueueTest, PushExtra) {
    Queue<int, 2> q;
    q.push(20);
    q.push(30);
    ASSERT_FALSE(q.push(40));
    ASSERT_EQ(q.size(), 2);
}

TEST(LFQueueTest, PopEmpty) {
    Queue<int, 32> q;
    int res;
    auto success = q.pop(res);
    ASSERT_FALSE(success);
}

TEST(LFQueueTest, SizeLinear) {
    Queue<int, 4> q;
    q.push(20);
    q.push(30);
    ASSERT_EQ(q.size(), 2);
}

TEST(LFQueueTest, SizeWraparound) {
    Queue<int, 3> q;
    q.push(20);
    q.push(30);
    q.push(40);
    int res;

    ASSERT_EQ(q.size(), 3);
}

// =========== Multithread correctness ============ //
namespace {

struct Traffic {
    int count = 1'000;
    std::chrono::microseconds producer_delay{0};
    std::chrono::microseconds consumer_delay{0};
};

template <std::size_t Capacity = 20>
void expect_spsc_transfer(Traffic traffic) {
    Queue<int, Capacity> q;
    std::vector<int> expected(traffic.count);
    std::iota(expected.begin(), expected.end(), 1);

    std::vector<int> received;
    received.reserve(traffic.count);

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);

    std::jthread produceT([&]() {
        for (int value : expected) {
            while (!q.push(value)) {
                if (std::chrono::steady_clock::now() >= deadline)
                    return;

                std::this_thread::yield();
            }
            if (traffic.producer_delay.count() > 0)
                std::this_thread::sleep_for(traffic.producer_delay);
        }
    });

    std::jthread consumeT([&]() {
        for (int i = 0; i < traffic.count; ++i) {
            int res;
            while (!q.pop(res)) {
                if (std::chrono::steady_clock::now() >= deadline)
                    return;

                std::this_thread::yield();
            }
            received.push_back(res);
            if (traffic.consumer_delay.count() > 0)
                std::this_thread::sleep_for(traffic.consumer_delay);
        }
    });

    produceT.join();
    consumeT.join();

    ASSERT_EQ(received.size(), expected.size())
        << "Timed out before receiving every item";
    EXPECT_EQ(expected, received);
    EXPECT_EQ(q.size(), 0);
}

} // namespace

TEST(LFQueueTest, MultiPushPopBulk) {
    expect_spsc_transfer<128>({.count = 10'000});
}

TEST(LFQueueTest, FasterProducer) {
    expect_spsc_transfer({.consumer_delay = std::chrono::microseconds{200}});
}

TEST(LFQueueTest, FasterConsumer) {
    expect_spsc_transfer({.producer_delay = std::chrono::microseconds{200}});
}

TEST(LFQueueTest, BurstyTraffic) {
    Queue<int, 20> q;
    constexpr int count = 4'096;
    constexpr std::array producerBursts{3, 47, 7, 29};
    constexpr std::array consumerBursts{31, 2, 43, 11};

    std::vector<int> expected(count);
    std::iota(expected.begin(), expected.end(), 1);

    std::vector<int> received;
    received.reserve(count);

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);

    // Independent burst sizes let either thread pause while the other continues.
    std::jthread produceT([&]() {
        size_t burst = 0;
        for (int index = 0; index < count;) {
            const int burstSize = producerBursts[burst++ % producerBursts.size()];
            for (int i = 0; i < burstSize && index < count; ++i, ++index) {
                while (!q.push(expected[index])) {
                    if (std::chrono::steady_clock::now() >= deadline)
                        return;

                    std::this_thread::yield();
                }
            }
            std::this_thread::sleep_for(std::chrono::microseconds(100));
        }
    });

    std::jthread consumeT([&]() {
        size_t burst = 0;
        while (received.size() < expected.size()) {
            const int burstSize = consumerBursts[burst++ % consumerBursts.size()];
            for (int i = 0; i < burstSize && received.size() < expected.size(); ++i) {
                int value;
                while (!q.pop(value)) {
                    if (std::chrono::steady_clock::now() >= deadline)
                        return;

                    std::this_thread::yield();
                }
                received.push_back(value);
            }
            std::this_thread::sleep_for(std::chrono::microseconds(200));
        }
    });

    produceT.join();
    consumeT.join();

    ASSERT_EQ(received.size(), expected.size())
        << "Timed out before receiving every item";
    EXPECT_EQ(received, expected);
    EXPECT_EQ(q.size(), 0);
}

} // namespace netstack::test
