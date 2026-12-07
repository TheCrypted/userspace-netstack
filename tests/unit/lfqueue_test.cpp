#include <lfqueue.hpp>
#include <gtest/gtest.h>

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
TEST(LFQueueTest, MultiPushPopBulk) {

}

} // namespace netstack::test
