#pragma once

#include <array>
#include <atomic>
#include <cstddef>

namespace netstack {

template <class T, size_t N> class Queue {
public:
    static_assert(N > 0);

    Queue() = default;
    ~Queue() = default;

    bool push(const T &item) {
        auto next = next_ind(pushCursor);
        if (next != popCursor) {
            d_arr[pushCursor] = item; // copies
            pushCursor = next;
            return true;
        }
        return false;
    }

    bool push(T &&item) {
        auto next = next_ind(pushCursor);
        if (next != popCursor) {
            d_arr[pushCursor] = std::move(item);
            pushCursor = next;
            return true;
        }
        return false;
    }

    bool pop(T &res) {
        if (pushCursor == popCursor)
            return false;

        res = d_arr[popCursor]; // copies

        popCursor = next_ind(popCursor);
        return true;
    }

    size_t size() {
        if (pushCursor < popCursor)
            return d_capacity - popCursor + pushCursor;
        return pushCursor - popCursor;
    }

private:
    static constexpr size_t d_capacity = N + 1;

    std::array<T, d_capacity> d_arr;
    std::atomic<int> pushCursor{0};
    std::atomic<int> popCursor{0};

    int next_ind(int ind) {
        if (ind + 1 >= d_capacity)
            ind = 0;
        else
            ++ind;

        return ind;
    }
};

} // namespace netstack
