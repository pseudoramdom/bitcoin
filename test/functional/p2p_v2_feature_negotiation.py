#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test transport feature negotiation in the version packets of the v2 transport."""

import random
import time

from test_framework.messages import NODE_P2P_V2
from test_framework.p2p import (
    P2P_SERVICES,
    P2PInterface,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.v2_p2p import (
    MAX_NEGOTIATION_PACKET_CONTENTS_LEN,
    TransportFeature,
    ser_negotiation_packet,
)

# The dummy features of the node (see src/dummy_transport_features.h).
DUMMY_FEATURE_ECHO = 240
DUMMY_FEATURE_DEFERRED_ECHO = 241
NONCE_LEN = 8


class UnsupportedFeature(TransportFeature):
    """A feature which the node does not support."""
    def __init__(self, header, payload=b""):
        self.header = header
        self.payload = payload

    def get_advertisement(self):
        return self.payload


class EchoFeature(TransportFeature):
    """The node's dummy feature in which the initiator echoes the responder's nonce in the version packets."""
    header = DUMMY_FEATURE_ECHO

    def get_advertisement(self):
        self.nonce = random.randbytes(NONCE_LEN)
        return self.nonce

    def process_advertisement(self, payload):
        assert_equal(len(payload), NONCE_LEN)
        return payload

    def process_selection(self, payload):
        return payload == self.nonce


class DeferredEchoFeature(TransportFeature):
    """The node's dummy feature in which the initiator echoes the responder's nonce in feature packets."""
    header = DUMMY_FEATURE_DEFERRED_ECHO

    def __init__(self):
        self.nonce = None  # the nonce picked as responder
        self.to_send = []
        self.packet_expected = False
        self.packets_received = 0

    def get_advertisement(self):
        self.nonce = random.randbytes(NONCE_LEN)
        return b""

    def process_advertisement(self, payload):
        assert_equal(payload, b"")
        self.packet_expected = True
        return b""

    def process_selection(self, payload):
        assert_equal(payload, b"")
        self.to_send.append(self.nonce)
        self.packet_expected = True
        return True

    def get_feature_packets(self):
        packets, self.to_send = self.to_send, []
        return packets

    def process_feature_packet(self, data):
        if not self.packet_expected:
            return False
        self.packet_expected = False
        self.packets_received += 1
        if self.nonce is not None:
            return data == self.nonce
        self.to_send.append(self.echo(data))
        return len(data) == NONCE_LEN

    def echo(self, nonce):
        return nonce

    def is_complete(self):
        return not self.to_send and not self.packet_expected


class WrongEchoFeature(EchoFeature):
    """Selects the feature with a nonce that is not the one advertised."""
    def process_advertisement(self, payload):
        return bytes([payload[0] ^ 1]) + payload[1:]


class WrongDeferredEchoFeature(DeferredEchoFeature):
    """Answers the nonce with a feature packet that is not its echo."""
    def echo(self, nonce):
        return bytes([nonce[0] ^ 1]) + nonce[1:]


class StallingDeferredEchoFeature(DeferredEchoFeature):
    """Never answers the nonce, which leaves the feature incomplete."""
    def process_feature_packet(self, data):
        self.packets_received += 1
        return True

    def is_complete(self):
        return False


class NegotiatingPeer(P2PInterface):
    """A P2PInterface that negotiates the given transport features in its v2 handshake, or sends the given
    version packet contents if it has none. As a responder, it can hold back its version packet until it has
    received the initiator's garbage terminator."""
    def __init__(self, features=(), *, transport_version=b"", pipeline_version_packet=True):
        super().__init__()
        self.features = list(features)
        self.transport_version = transport_version
        self.pipeline_version_packet = pipeline_version_packet
        self.was_connected = False

    def connection_made(self, transport):
        self.v2_state.features = self.features
        self.v2_state.transport_version = self.transport_version
        self.v2_state.pipeline_version_packet = self.pipeline_version_packet
        self.was_connected = True
        super().connection_made(transport)

    def wait_for_connect_and_disconnect(self):
        self.wait_until(lambda: self.was_connected and not self.is_connected, check_connected=False)


class V2FeatureNegotiationTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        dummy_features = [f"-v2dummyfeature={DUMMY_FEATURE_ECHO}", f"-v2dummyfeature={DUMMY_FEATURE_DEFERRED_ECHO}"]
        self.extra_args = [
            ["-v2transport=1"],
            ["-v2transport=1"] + dummy_features,
            ["-v2transport=1", "-peertimeout=3"] + dummy_features[::-1],
        ]

    def setup_network(self):
        self.setup_nodes()

    def run_test(self):
        self.test_node_without_features()
        self.test_responder()
        self.test_initiator()
        self.test_nodes()
        self.test_responder_disconnects()
        self.test_initiator_disconnects()
        self.test_handshake_timeout()

    def add_inbound(self, node, peer):
        return node.add_p2p_connection(peer, supports_v2_p2p=True)

    def add_outbound(self, node, peer):
        self.outbound_idx = getattr(self, "outbound_idx", -1) + 1
        return node.add_outbound_p2p_connection(peer, p2p_idx=self.outbound_idx, supports_v2_p2p=True, advertise_v2_p2p=True)

    def add_inbound_rejected(self, node, peer, expected_log):
        """Connect a peer to the node, which is expected to disconnect it during the v2 handshake."""
        with node.assert_debug_log([expected_log]):
            node.add_p2p_connection(peer, supports_v2_p2p=True, wait_for_verack=False, send_version=False, expect_success=False)
            peer.wait_for_connect_and_disconnect()

    def add_outbound_rejected(self, node, peer, expected_log):
        """Have the node connect to a peer, which it is expected to disconnect during the v2 handshake."""
        self.outbound_idx = getattr(self, "outbound_idx", -1) + 1

        def connect(address, port):
            node.addconnection(f"{address}:{port}", "outbound-full-relay", True)

        with node.assert_debug_log([expected_log]):
            peer.peer_accept_connection(
                connect_cb=connect, connect_id=self.outbound_idx + 1, net=self.chain, timeout_factor=self.options.timeout_factor,
                supports_v2_p2p=True, reconnect=False, services=P2P_SERVICES | NODE_P2P_V2)()
            peer.wait_for_connect_and_disconnect()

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

    def test_responder(self):
        node = self.nodes[1]

        self.log.info("A responder advertises its features, and negotiates those its peer selects")
        peer = self.add_inbound(node, NegotiatingPeer([DeferredEchoFeature(), EchoFeature(), UnsupportedFeature(250)]))
        assert_equal(list(peer.v2_state.received_features), [DUMMY_FEATURE_ECHO, DUMMY_FEATURE_DEFERRED_ECHO])
        assert_equal(len(peer.v2_state.received_features[DUMMY_FEATURE_ECHO]), NONCE_LEN)
        assert_equal(peer.v2_state.received_features[DUMMY_FEATURE_DEFERRED_ECHO], b"")
        self.check_negotiated(node, peer, [DUMMY_FEATURE_ECHO, DUMMY_FEATURE_DEFERRED_ECHO])

        self.log.info("A responder negotiates a feature without feature packets, which adds no round trip")
        peer = self.add_inbound(node, NegotiatingPeer([EchoFeature()]))
        self.check_negotiated(node, peer, [DUMMY_FEATURE_ECHO])

        self.log.info("A responder negotiates a feature with feature packets")
        feature = DeferredEchoFeature()
        peer = self.add_inbound(node, NegotiatingPeer([feature]))
        assert_equal(feature.packets_received, 1)
        self.check_negotiated(node, peer, [DUMMY_FEATURE_DEFERRED_ECHO])

        self.log.info("A responder negotiates nothing with a peer that selects nothing, as BIP324 peers do")
        peer = self.add_inbound(node, NegotiatingPeer())
        assert_equal(list(peer.v2_state.received_features), [DUMMY_FEATURE_ECHO, DUMMY_FEATURE_DEFERRED_ECHO])
        self.check_negotiated(node, peer, [])

    def test_initiator(self):
        node = self.nodes[1]

        self.log.info("An initiator selects the features it supports, in the order they are advertised")
        feature = DeferredEchoFeature()
        peer = self.add_outbound(node, NegotiatingPeer([feature, UnsupportedFeature(250, b"\x01"), EchoFeature()]))
        assert_equal(list(peer.v2_state.received_features), [DUMMY_FEATURE_DEFERRED_ECHO, DUMMY_FEATURE_ECHO])
        assert_equal(feature.packets_received, 1)
        self.check_negotiated(node, peer, [DUMMY_FEATURE_DEFERRED_ECHO, DUMMY_FEATURE_ECHO])

        self.log.info("An initiator sends its garbage terminator before it has received the advertisement")
        peer = self.add_outbound(node, NegotiatingPeer([EchoFeature(), DeferredEchoFeature()], pipeline_version_packet=False))
        self.check_negotiated(node, peer, [DUMMY_FEATURE_ECHO, DUMMY_FEATURE_DEFERRED_ECHO])

        self.log.info("An initiator selects nothing from a peer that advertises nothing, as BIP324 peers do")
        peer = self.add_outbound(node, NegotiatingPeer())
        assert_equal(peer.v2_state.received_features, {})
        self.check_negotiated(node, peer, [])

    def test_nodes(self):
        self.log.info("Two nodes negotiate the features both support, in the responder's order")
        self.connect_nodes(1, 2)
        info_1, info_2 = self.nodes[1].getpeerinfo()[-1], self.nodes[2].getpeerinfo()[-1]
        assert_equal(info_1["transport_protocol_type"], "v2")
        assert_equal(info_1["session_id"], info_2["session_id"])
        assert_equal(info_1["transport_features"], [DUMMY_FEATURE_DEFERRED_ECHO, DUMMY_FEATURE_ECHO])
        assert_equal(info_2["transport_features"], [DUMMY_FEATURE_DEFERRED_ECHO, DUMMY_FEATURE_ECHO])
        self.disconnect_nodes(1, 2)

        self.log.info("A node with features and a node without negotiate nothing")
        for initiator, responder in [(0, 1), (1, 0)]:
            self.connect_nodes(initiator, responder)
            for node in [self.nodes[initiator], self.nodes[responder]]:
                assert_equal(node.getpeerinfo()[-1]["transport_protocol_type"], "v2")
                assert_equal(node.getpeerinfo()[-1]["transport_features"], [])
            self.disconnect_nodes(initiator, responder)

    def test_responder_disconnects(self):
        node = self.nodes[1]

        self.log.info("A responder disconnects a peer whose selection it cannot parse")
        self.add_inbound_rejected(node, NegotiatingPeer(transport_version=b"\x02\xf0"), "cannot parse negotiation packet")

        self.log.info("A responder disconnects a peer that selects a feature which was not advertised")
        selection = ser_negotiation_packet([(250, b"")])
        self.add_inbound_rejected(node, NegotiatingPeer(transport_version=selection), "selection of feature 250 which was not advertised")

        self.log.info("A responder disconnects a peer that selects a feature with a payload it cannot be performed with")
        self.add_inbound_rejected(node, NegotiatingPeer([WrongEchoFeature()]), "cannot perform selected feature 240")

        self.log.info("A responder disconnects a peer whose selection is too large")
        selection = bytes(MAX_NEGOTIATION_PACKET_CONTENTS_LEN + 1)
        self.add_inbound_rejected(node, NegotiatingPeer(transport_version=selection), "negotiation packet too large")

        self.log.info("A responder disconnects a peer that sends a feature packet it does not expect")
        self.add_inbound_rejected(node, NegotiatingPeer([WrongDeferredEchoFeature()]), "unexpected feature packet")

    def test_initiator_disconnects(self):
        node = self.nodes[1]

        self.log.info("An initiator disconnects from a peer whose advertisement it cannot parse")
        self.add_outbound_rejected(node, NegotiatingPeer(transport_version=b"\x02\xf0"), "cannot parse negotiation packet")

        self.log.info("An initiator disconnects from a peer whose advertisement is too large")
        advertisement = ser_negotiation_packet([(250, bytes(MAX_NEGOTIATION_PACKET_CONTENTS_LEN))])
        self.add_outbound_rejected(node, NegotiatingPeer(transport_version=advertisement), "negotiation packet too large")

    def test_handshake_timeout(self):
        node = self.nodes[2]

        self.log.info("A feature that is not completed counts toward the v2 handshake timeout")
        node.setmocktime(int(time.time()))
        feature = StallingDeferredEchoFeature()
        peer = NegotiatingPeer([feature])
        with node.assert_debug_log(["V2 handshake timeout, disconnecting peer"]):
            node.add_p2p_connection(peer, supports_v2_p2p=True, wait_for_verack=False, send_version=False, wait_for_v2_handshake=False)
            peer.wait_until(lambda: feature.packets_received == 1)
            assert_equal(node.getpeerinfo()[-1]["transport_protocol_type"], "detecting")
            node.bumpmocktime(4)  # `InactivityCheck()` triggers now
            peer.wait_for_disconnect()
        node.setmocktime(0)


if __name__ == '__main__':
    V2FeatureNegotiationTest(__file__).main()
