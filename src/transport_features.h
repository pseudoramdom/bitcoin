// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TRANSPORT_FEATURES_H
#define BITCOIN_TRANSPORT_FEATURES_H

#include <cstdint>
#include <optional>
#include <span>
#include <vector>

/** A feature as it appears in a negotiation packet, which is the v2 transport's version packet
 *  with its contents specified as a list of features. */
struct TransportFeatureData {
    uint8_t header;
    std::vector<uint8_t> payload;

    friend bool operator==(const TransportFeatureData&, const TransportFeatureData&) = default;
};

/** Parse the contents of a negotiation packet.
 *
 * Returns the features in order of appearance, or std::nullopt if the contents cannot be parsed.
 * Only the first occurrence of a header is returned. Whether a header is supported is left to
 * the caller. */
std::optional<std::vector<TransportFeatureData>> ParseNegotiationPacket(std::span<const uint8_t> contents) noexcept;

/** Serialize features into the contents of a negotiation packet. */
std::vector<uint8_t> EncodeNegotiationPacket(std::span<const TransportFeatureData> features) noexcept;

#endif // BITCOIN_TRANSPORT_FEATURES_H
