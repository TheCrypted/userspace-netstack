#include <gtest/gtest.h>

#include <packet_utils.hpp>

namespace netstack::test {

TEST(UtilTest, ConsumeStrSimpleSuccess) {
    std::string_view str_view{"test works"};
    std::string result;

    consume(result, str_view);
    ASSERT_EQ(result, "test");
}

TEST(UtilTest, ConsumeStrWhitespaceStart) {
    std::string_view str_view{" test works"};
    std::string result;

    consume(result, str_view);
    ASSERT_EQ(result, "test");
}

TEST(UtilTest, ConsumeMultipleWhitespace) {
    std::string_view str_view{"     test works  "};
    std::string result;

    consume(result, str_view);
    ASSERT_EQ(result, "test");
    consume(result, str_view);
    ASSERT_EQ(result, "works");
}

TEST(UtilTest, ConsumeNothingDoesntFail) {
    std::string_view str_view{""};
    std::string result;
    size_t resNum{1312}; // meaningless sentinel val

    consume(result, str_view);
    consume(result, str_view);
    ASSERT_EQ(result.size(), 0);
    ASSERT_EQ(resNum, 1312);
}

TEST(UtilTest, ConsumeNumSimpleSuccess) {
    std::string_view str_view{"10 works"};
    size_t res;

    consume(res, str_view);
    ASSERT_EQ(res, 10);
}

TEST(UtilTest, ConsumeNumWhitespaceStart) {
    std::string_view str_view{" 12 works"};
    size_t result;

    consume(result, str_view);
    ASSERT_EQ(result, 12);
}

TEST(UtilTest, ConsumeNumMultipleWhitespace) {
    std::string_view str_view{"     13 14001  "};
    size_t result;

    consume(result, str_view);
    ASSERT_EQ(result, 13);
    consume(result, str_view);
    ASSERT_EQ(result, 14001);
}

TEST(UtilTest, ConsumeEndingWithStr) {
    std::string_view str_view{"      14001"};
    std::string resStr;

    consume(resStr, str_view);
    ASSERT_EQ(resStr, "14001");
}

TEST(UtilTest, ConsumeEndingWithNum) {
    std::string_view str_view{"      14001"};
    size_t resNum;

    consume(resNum, str_view);
    ASSERT_EQ(resNum, 14001);
}

TEST(UtilTest, ConsumeTimestampConvertsOffsetsAndFractionsToUtcSeconds) {
    struct Case {
        std::string_view input;
        std::chrono::seconds expected;
    };
    const Case cases[] = {
        {"1970-01-01T00:00:00Z", std::chrono::seconds{0}},
        {"1970-01-01T00:00:00+00:00", std::chrono::seconds{0}},
        {"1970-01-01T00:00:00-00:00", std::chrono::seconds{0}},
        {"1970-01-01T02:00:00+02:00", std::chrono::seconds{0}},
        {"1969-12-31T18:30:00-05:30", std::chrono::seconds{0}},
        {"1970-01-01T00:30:00+01:00", std::chrono::seconds{-1800}},
        {"1969-12-31T23:30:00-01:00", std::chrono::seconds{1800}},
        {"1970-01-01T00:00:00+00:30", std::chrono::seconds{-1800}},
        {"1970-01-01T00:00:00-00:30", std::chrono::seconds{1800}},
        {"1970-01-01T00:00:00+23:59", std::chrono::seconds{-86340}},
        {"1970-01-01T00:00:00-23:59", std::chrono::seconds{86340}},
        {"1970-01-01T00:00:00.1Z", std::chrono::seconds{0}},
        {"1970-01-01T00:00:00.123456Z", std::chrono::seconds{0}},
        {"1970-01-01T02:00:00.999999+02:00", std::chrono::seconds{0}},
        {"1969-12-31T23:59:59.9Z", std::chrono::seconds{-1}},
    };

    for (const auto &test : cases) {
        SCOPED_TRACE(test.input);
        auto remaining = test.input;
        std::chrono::sys_seconds result{std::chrono::seconds{42}};

        consume(result, remaining);

        EXPECT_EQ(result.time_since_epoch(), test.expected);
        EXPECT_TRUE(remaining.empty());
    }
}

TEST(UtilTest, ConsumeTimestampAdvancesViewAndCanBeCalledRepeatedly) {
    std::string_view remaining{" \t1970-01-01T00:00:00Z 1970-01-01T00:00:01Z hostname"};
    const auto original = remaining;
    std::chrono::sys_seconds result;

    consume(result, remaining);
    EXPECT_EQ(result.time_since_epoch(), std::chrono::seconds{0});
    EXPECT_EQ(remaining, " 1970-01-01T00:00:01Z hostname");
    EXPECT_EQ(remaining.data(), original.data() + 22);

    consume(result, remaining);
    EXPECT_EQ(result.time_since_epoch(), std::chrono::seconds{1});
    EXPECT_EQ(remaining, " hostname");
}

TEST(UtilTest, ConsumeTimestampAcceptsLeapDay) {
    std::string_view remaining{"2000-02-29T12:34:56Z"};
    std::chrono::sys_seconds result;

    consume(result, remaining);

    // Independently known Unix timestamp for this leap-day instant.
    EXPECT_EQ(result.time_since_epoch(), std::chrono::seconds{951827696});
}

TEST(UtilTest, ConsumeTimestampRejectsInvalidInputWithoutChangingArguments) {
    const std::string_view cases[] = {
        "",
        " \t",
        "-",
        " - hostname",
        "1970/01/01T00:00:00Z",
        "1970-01-01t00:00:00Z",
        "1970-01-01T00:00:00z",
        "1970-01-01T00-00-00Z",
        "197x-01-01T00:00:00Z",
        "1970--1-01T00:00:00Z",
        "1970-00-01T00:00:00Z",
        "1970-13-01T00:00:00Z",
        "1970-01-00T00:00:00Z",
        "1970-01-32T00:00:00Z",
        "1970-02-29T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "2000-02-30T00:00:00Z",
        "1970-01-01T24:00:00Z",
        "1970-01-01T00:60:00Z",
        "1970-01-01T00:00:60Z",
        "1970-01-01T-1:00:00Z",
        "1970-01-01T00:00:00",
        "1970-01-01T00:00:00.Z",
        "1970-01-01T00:00:00.1234567Z",
        "1970-01-01T00:00:00.123456",
        "1970-01-01T00:00:00+2:00",
        "1970-01-01T00:00:00+0200",
        "1970-01-01T00:00:00+24:00",
        "1970-01-01T00:00:00+00:60",
        "1970-01-01T00:00:00+00:0x",
        "1970-01-01T00:00:00Zextra",
        "1970-01-01T00:00:00Z+00:00",
    };

    for (const auto input : cases) {
        SCOPED_TRACE(input);
        auto remaining = input;
        const std::chrono::sys_seconds original{std::chrono::seconds{42}};
        auto result = original;

        EXPECT_THROW(consume(result, remaining), std::invalid_argument);

        EXPECT_EQ(result, original);
        EXPECT_EQ(remaining, input);
        EXPECT_EQ(remaining.data(), input.data());
    }
}

TEST(UtilTest, ConsumeTimestampRejectsEveryTruncatedPrefix) {
    constexpr std::string_view timestamp{"1970-01-01T00:00:00.123456+02:30"};

    for (size_t length = 0; length < timestamp.size(); ++length) {
        SCOPED_TRACE(length);
        const auto input = timestamp.substr(0, length);
        auto remaining = input;
        const std::chrono::sys_seconds original{std::chrono::seconds{42}};
        auto result = original;

        EXPECT_THROW(consume(result, remaining), std::invalid_argument);

        EXPECT_EQ(result, original);
        EXPECT_EQ(remaining, input);
    }
}

} // namespace netstack::test
