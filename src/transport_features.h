// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TRANSPORT_FEATURES_H
#define BITCOIN_TRANSPORT_FEATURES_H

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

/** The maximum size of the contents of a negotiation packet. */
inline constexpr size_t MAX_NEGOTIATION_PACKET_CONTENTS_LEN{4'000'000};

/** The maximum size of the payload we give a feature in a negotiation packet. Payloads of this
 *  size fit in the contents together even if every header is in use, so that no feature has to
 *  take into account what the others send. A feature with more to send omits its payload, and
 *  sends it in a feature packet. Payloads we receive are only limited by the size of the
 *  contents. */
inline constexpr size_t MAX_NEGOTIATION_PAYLOAD_LEN{15 * 1024};

/** Feature header reserved for an alternative header format. It is never sent, and ignored when
 *  received in an advertisement. */
inline constexpr uint8_t TRANSPORT_FEATURE_HEADER_RESERVED{0};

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

/** A modification to the v2 transport that can be negotiated per connection.
 *
 * The responder advertises the features it supports in its negotiation packet, and the initiator
 * selects from them in its own. A feature is negotiated if it is in both. A negotiated feature can
 * exchange feature packets, which extend the handshake: no messages are sent before every
 * negotiated feature is complete.
 *
 * A V2Transport owns one object per feature it supports. It only calls them while holding its
 * receive lock, so calls are never concurrent.
 */
class TransportFeature
{
public:
    virtual ~TransportFeature() = default;

    /** The header that identifies this feature. Cannot be TRANSPORT_FEATURE_HEADER_RESERVED. */
    virtual uint8_t Header() const noexcept = 0;

    /** Whether this feature cannot be negotiated together with the feature with the given header.
     *  It is enough for one of two features to report the other. */
    virtual bool IsIncompatibleWith(uint8_t header) const noexcept { return false; }

    /** (Responder) Get the payload to advertise this feature with, of at most
     *  MAX_NEGOTIATION_PAYLOAD_LEN bytes. */
    virtual std::vector<uint8_t> GetAdvertisement() noexcept = 0;

    /** (Initiator) Process the payload this feature was advertised with.
     *
     * Returns the payload to select the feature with, of at most MAX_NEGOTIATION_PAYLOAD_LEN
     * bytes, or std::nullopt to not select it. */
    virtual std::optional<std::vector<uint8_t>> ProcessAdvertisement(std::span<const uint8_t> payload) noexcept = 0;

    /** (Responder) Process the payload this feature was selected with.
     *
     * Returns false if the feature cannot be performed, which closes the connection. */
    virtual bool ProcessSelection(std::span<const uint8_t> payload) noexcept = 0;

    /** Take the next feature packet that is to be sent now, without its header, if there is one.
     *
     * Called until it returns std::nullopt once the feature is negotiated, and again after every
     * feature packet received for it. */
    virtual std::optional<std::vector<uint8_t>> TakeFeaturePacket() noexcept { return std::nullopt; }

    /** Process a received feature packet, given without its header.
     *
     * Returns false if the packet is not one this feature expects, which closes the connection. */
    virtual bool ProcessFeaturePacket(std::span<const uint8_t> data) noexcept { return false; }

    /** Whether every feature packet this feature requires has been returned by
     *  TakeFeaturePacket(), and every one it expects has been processed. */
    virtual bool IsComplete() const noexcept { return true; }
};

#endif // BITCOIN_TRANSPORT_FEATURES_H
