// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_DUMMY_TRANSPORT_FEATURES_H
#define BITCOIN_DUMMY_TRANSPORT_FEATURES_H

#include <transport_features.h>

#include <cstdint>
#include <memory>
#include <span>
#include <vector>

/** Dummy features, which exist to try out transport feature negotiation. Their headers are from
 *  the range reserved for experiments.
 *
 * In both, the responder picks a random nonce and the initiator echoes it:
 *
 * - With DUMMY_FEATURE_ECHO, the responder advertises the feature with the nonce, and the
 *   initiator selects it with the echo. No feature packets are needed, so the feature adds no
 *   round trip to the handshake.
 * - With DUMMY_FEATURE_DEFERRED_ECHO, both omit their payload. The responder sends the nonce in a
 *   feature packet once the feature is selected, and the initiator answers with the echo in a
 *   feature packet of its own.
 */
inline constexpr uint8_t DUMMY_FEATURE_ECHO{240};
inline constexpr uint8_t DUMMY_FEATURE_DEFERRED_ECHO{241};

/** Whether the header is that of a dummy feature. */
bool IsDummyTransportFeature(uint8_t header) noexcept;

/** Construct the dummy features with the given headers, for one connection. */
std::vector<std::unique_ptr<TransportFeature>> MakeDummyTransportFeatures(std::span<const uint8_t> headers) noexcept;

#endif // BITCOIN_DUMMY_TRANSPORT_FEATURES_H
