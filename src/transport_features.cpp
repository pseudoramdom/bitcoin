// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <transport_features.h>

#include <serialize.h>
#include <span.h>
#include <streams.h>

#include <bitset>
#include <ios>
#include <utility>

// One feature per header other than the reserved one, each with the largest payload we send.
static_assert(255 * (GetSizeOfCompactSize(1 + MAX_NEGOTIATION_PAYLOAD_LEN) + 1 + MAX_NEGOTIATION_PAYLOAD_LEN) <= MAX_NEGOTIATION_PACKET_CONTENTS_LEN);

std::optional<std::vector<TransportFeatureData>> ParseNegotiationPacket(std::span<const uint8_t> contents) noexcept
{
    std::vector<TransportFeatureData> features;
    std::bitset<256> seen;
    SpanReader reader{contents};
    try {
        while (!reader.empty()) {
            const uint64_t length{ReadCompactSize(reader)};
            // The length covers the header as well as the payload, so it cannot be zero.
            if (length == 0 || length > reader.size()) return std::nullopt;
            uint8_t header;
            reader >> header;
            if (seen[header]) {
                reader.ignore(length - 1);
                continue;
            }
            seen.set(header);
            std::vector<uint8_t> payload(length - 1);
            reader.read(MakeWritableByteSpan(payload));
            features.push_back({header, std::move(payload)});
        }
    } catch (const std::ios_base::failure&) {
        // A length is truncated or not minimally encoded.
        return std::nullopt;
    }
    return features;
}

std::vector<uint8_t> EncodeNegotiationPacket(std::span<const TransportFeatureData> features) noexcept
{
    std::vector<uint8_t> contents;
    VectorWriter writer{contents, 0};
    for (const auto& [header, payload] : features) {
        WriteCompactSize(writer, payload.size() + 1);
        writer << header;
        writer.write(MakeByteSpan(payload));
    }
    return contents;
}
