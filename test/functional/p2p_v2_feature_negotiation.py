#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test transport feature negotiation in the version packets of the v2 transport."""

from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.v2_p2p import (
    TransportFeature,
    ser_negotiation_packet,
)


class UnsupportedFeature(TransportFeature):
    """A feature which the node does not support."""
    def __init__(self, header, payload=b""):
        self.header = header
        self.payload = payload

    def get_advertisement(self):
        return self.payload


class NegotiatingPeer(P2PInterface):
    """A P2PInterface that negotiates the given transport features in its v2 handshake, or sends the given
    version packet contents if it has none."""
    def __init__(self, features=(), *, transport_version=b""):
        super().__init__()
        self.features = list(features)
        self.transport_version = transport_version

    def connection_made(self, transport):
        self.v2_state.features = self.features
        self.v2_state.transport_version = self.transport_version
        super().connection_made(transport)


class V2FeatureNegotiationTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.extra_args = [["-v2transport=1"]]

    def run_test(self):
        self.test_node_without_features()

    def add_inbound(self, node, peer):
        return node.add_p2p_connection(peer, supports_v2_p2p=True)

    def add_outbound(self, node, peer):
        self.outbound_idx = getattr(self, "outbound_idx", -1) + 1
        return node.add_outbound_p2p_connection(peer, p2p_idx=self.outbound_idx, supports_v2_p2p=True, advertise_v2_p2p=True)

    def check_negotiated(self, node, peer, headers):
        """Check which features both sides of the latest connection consider negotiated, and that it works."""
        assert_equal([feature.header for feature in peer.v2_state.negotiated_features], headers)
        peer_info = node.getpeerinfo()[-1]
        assert_equal(peer_info["transport_protocol_type"], "v2")
        assert_equal(peer_info["session_id"], peer.v2_state.peer["session_id"].hex())
        assert_equal(peer_info["transport_features"], headers)
        peer.sync_with_ping()

    def test_node_without_features(self):
        """A node that supports no features behaves as BIP324 specifies: its version packet is empty, and it
        ignores the contents of the one it receives."""
        node = self.nodes[0]
        features = [UnsupportedFeature(240, b"\xa1\xa2\xa3"), UnsupportedFeature(241)]

        self.log.info("A responder without features advertises none, so its peer selects nothing")
        peer = self.add_inbound(node, NegotiatingPeer(features))
        assert_equal(peer.v2_state.received_features, {})
        self.check_negotiated(node, peer, [])

        self.log.info("A responder without features ignores a selection of features it did not advertise")
        peer = self.add_inbound(node, NegotiatingPeer(transport_version=ser_negotiation_packet([(240, b"\xa3\xa2\xa1")])))
        assert_equal(peer.v2_state.received_features, {})
        self.check_negotiated(node, peer, [])

        self.log.info("An initiator without features selects nothing from what its peer advertises")
        peer = self.add_outbound(node, NegotiatingPeer(features))
        assert_equal(peer.v2_state.received_features, {})
        self.check_negotiated(node, peer, [])

        self.log.info("An initiator without features ignores an advertisement that cannot be parsed")
        peer = self.add_outbound(node, NegotiatingPeer(transport_version=b"\x02\xf0"))
        assert_equal(peer.v2_state.received_features, {})
        self.check_negotiated(node, peer, [])


if __name__ == '__main__':
    V2FeatureNegotiationTest(__file__).main()
