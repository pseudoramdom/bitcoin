// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <transport_features.h>

#include <test/fuzz/fuzz.h>

#include <bitset>
#include <cassert>
#include <cstddef>

FUZZ_TARGET(transport_features_negotiation_packet)
{
    const auto features{ParseNegotiationPacket(buffer)};
    if (!features) return;

    std::bitset<256> seen;
    size_t encoded_size{0};
    for (const auto& feature : *features) {
        assert(!seen[feature.header]);
        seen.set(feature.header);
        encoded_size += feature.payload.size() + 1;
    }
    // Every feature takes at least one byte for its length, and repeated headers are dropped.
    assert(encoded_size + features->size() <= buffer.size());

    const auto encoded{EncodeNegotiationPacket(*features)};
    assert(encoded.size() <= buffer.size());
    assert(ParseNegotiationPacket(encoded) == features);
}
