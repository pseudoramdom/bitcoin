// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <dummy_transport_features.h>

#include <random.h>
#include <util/check.h>

#include <algorithm>
#include <cstddef>
#include <optional>
#include <utility>

namespace {

class DummyTransportFeature final : public TransportFeature
{
    static constexpr size_t NONCE_LEN{8};

    const uint8_t m_header;
    /** (Responder) The nonce the initiator has to echo. */
    std::vector<uint8_t> m_nonce;
    /** The data of the feature packet that is ready to be sent, if any. */
    std::optional<std::vector<uint8_t>> m_packet_to_send;
    /** Whether a feature packet is expected. */
    bool m_packet_expected{false};

    bool IsDeferred() const noexcept { return m_header == DUMMY_FEATURE_DEFERRED_ECHO; }

public:
    explicit DummyTransportFeature(uint8_t header) noexcept : m_header{header} {}

    uint8_t Header() const noexcept override { return m_header; }

    std::vector<uint8_t> GetAdvertisement() noexcept override
    {
        m_nonce = FastRandomContext().randbytes<uint8_t>(NONCE_LEN);
        // An empty payload shows that it is omitted, and follows in a feature packet.
        return IsDeferred() ? std::vector<uint8_t>{} : m_nonce;
    }

    std::optional<std::vector<uint8_t>> ProcessAdvertisement(std::span<const uint8_t> payload) noexcept override
    {
        if (IsDeferred()) {
            if (!payload.empty()) return std::nullopt;
            m_packet_expected = true;
            return std::vector<uint8_t>{};
        }
        if (payload.size() != NONCE_LEN) return std::nullopt;
        return std::vector<uint8_t>(payload.begin(), payload.end());
    }

    bool ProcessSelection(std::span<const uint8_t> payload) noexcept override
    {
        if (IsDeferred()) {
            if (!payload.empty()) return false;
            m_packet_to_send = m_nonce;
            m_packet_expected = true;
            return true;
        }
        return std::ranges::equal(payload, m_nonce);
    }

    std::optional<std::vector<uint8_t>> TakeFeaturePacket() noexcept override
    {
        return std::exchange(m_packet_to_send, std::nullopt);
    }

    bool ProcessFeaturePacket(std::span<const uint8_t> data) noexcept override
    {
        if (!m_packet_expected) return false;
        m_packet_expected = false;
        // The responder expects the echo of its nonce.
        if (!m_nonce.empty()) return std::ranges::equal(data, m_nonce);
        // The initiator expects the nonce, which it echoes.
        if (data.size() != NONCE_LEN) return false;
        m_packet_to_send = std::vector<uint8_t>(data.begin(), data.end());
        return true;
    }

    bool IsComplete() const noexcept override { return !m_packet_to_send && !m_packet_expected; }
};

} // namespace

bool IsDummyTransportFeature(uint8_t header) noexcept
{
    return header == DUMMY_FEATURE_ECHO || header == DUMMY_FEATURE_DEFERRED_ECHO;
}

std::vector<std::unique_ptr<TransportFeature>> MakeDummyTransportFeatures(std::span<const uint8_t> headers) noexcept
{
    std::vector<std::unique_ptr<TransportFeature>> features;
    for (const uint8_t header : headers) {
        if (!Assume(IsDummyTransportFeature(header))) continue;
        features.push_back(std::make_unique<DummyTransportFeature>(header));
    }
    return features;
}
