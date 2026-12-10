// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <transport_features.h>

#include <crypto/hex_base.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace {

using Features = std::vector<TransportFeatureData>;

std::optional<Features> Parse(std::string_view hex)
{
    return ParseNegotiationPacket(ParseHex(hex));
}

} // namespace

BOOST_AUTO_TEST_SUITE(transport_features_tests)

BOOST_AUTO_TEST_CASE(parse_negotiation_packet)
{
    // An empty negotiation packet is what BIP324 nodes send as version packet.
    BOOST_CHECK(Parse("") == Features{});

    // Payloads can be empty.
    BOOST_CHECK(Parse("0101") == (Features{{1, {}}}));
    BOOST_CHECK(Parse("03f0aabb") == (Features{{240, {0xaa, 0xbb}}}));

    // Features are returned in order of appearance, whatever their header.
    BOOST_CHECK(Parse("02050a" "0100" "0103") == (Features{{5, {0x0a}}, {0, {}}, {3, {}}}));

    // Only the first occurrence of a header counts.
    BOOST_CHECK(Parse("0207aa" "0102" "0207bb" "0107") == (Features{{7, {0xaa}}, {2, {}}}));

    // The length covers the header, so it cannot be zero.
    BOOST_CHECK(!Parse("00"));
    BOOST_CHECK(!Parse("0101" "00"));

    // The length cannot exceed what remains.
    BOOST_CHECK(!Parse("01"));
    BOOST_CHECK(!Parse("0201"));
    BOOST_CHECK(!Parse("0101" "0302aa"));
    // That also holds for a repeated header, whose payload is otherwise skipped.
    BOOST_CHECK(!Parse("0101" "0201"));

    // Truncated lengths.
    BOOST_CHECK(!Parse("fd"));
    BOOST_CHECK(!Parse("fdfd"));
    BOOST_CHECK(!Parse("fe000001"));
    BOOST_CHECK(!Parse("ff00000000010000"));

    // Lengths have to be minimally encoded.
    BOOST_CHECK(!Parse("fd0100" "01"));
    BOOST_CHECK(!Parse("fdfc00" + std::string(2 * 252, '0')));
    BOOST_CHECK(!Parse("feffff0000" + std::string(2 * 65535, '0')));
    BOOST_CHECK(!Parse("ff0100000000000000" "01"));

    // 252 is the largest length with a 1-byte encoding, 253 the smallest with a 3-byte one.
    {
        auto features = Parse("fc" "09" + std::string(2 * 251, '0'));
        BOOST_REQUIRE(features && features->size() == 1);
        BOOST_CHECK_EQUAL(features->front().header, 9);
        BOOST_CHECK_EQUAL(features->front().payload.size(), 251U);
    }
    {
        auto features = Parse("fdfd00" "09" + std::string(2 * 252, '0'));
        BOOST_REQUIRE(features && features->size() == 1);
        BOOST_CHECK_EQUAL(features->front().payload.size(), 252U);
    }
    // 65536 is the smallest length with a 5-byte encoding.
    {
        auto features = Parse("fe00000100" "09" + std::string(2 * 65535, '0'));
        BOOST_REQUIRE(features && features->size() == 1);
        BOOST_CHECK_EQUAL(features->front().payload.size(), 65535U);
    }
}

BOOST_AUTO_TEST_CASE(encode_negotiation_packet)
{
    BOOST_CHECK(EncodeNegotiationPacket({}).empty());

    const Features features{{240, {0xaa, 0xbb}}, {1, {}}, {9, std::vector<uint8_t>(252, 0x11)}};
    const auto contents{EncodeNegotiationPacket(features)};
    BOOST_CHECK_EQUAL(HexStr(contents), "03f0aabb" "0101" "fdfd00" "09" + std::string(2 * 252, '1'));
    BOOST_CHECK(ParseNegotiationPacket(contents) == features);
}

BOOST_AUTO_TEST_SUITE_END()
