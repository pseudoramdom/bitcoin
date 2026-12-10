#!/usr/bin/env python3
# Copyright (c) 2022-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Class for v2 P2P protocol (see BIP 324)"""

import random
import unittest

from .crypto.bip324_cipher import FSChaCha20Poly1305
from .crypto.chacha20 import FSChaCha20
from .crypto.ellswift import ellswift_create, ellswift_ecdh_xonly
from .crypto.hkdf import hkdf_sha256
from .key import TaggedHash
from .messages import (
    MAGIC_BYTES,
    ser_compact_size,
)


CHACHA20POLY1305_EXPANSION = 16
HEADER_LEN = 1
IGNORE_BIT_POS = 7
LENGTH_FIELD_LEN = 3
MAX_GARBAGE_LEN = 4095
MAX_NEGOTIATION_PACKET_CONTENTS_LEN = 4000000

SHORTID = {
    1: b"addr",
    2: b"block",
    3: b"blocktxn",
    4: b"cmpctblock",
    5: b"feefilter",
    6: b"filteradd",
    7: b"filterclear",
    8: b"filterload",
    9: b"getblocks",
    10: b"getblocktxn",
    11: b"getdata",
    12: b"getheaders",
    13: b"headers",
    14: b"inv",
    15: b"mempool",
    16: b"merkleblock",
    17: b"notfound",
    18: b"ping",
    19: b"pong",
    20: b"sendcmpct",
    21: b"tx",
    22: b"getcfilters",
    23: b"cfilter",
    24: b"getcfheaders",
    25: b"cfheaders",
    26: b"getcfcheckpt",
    27: b"cfcheckpt",
    28: b"addrv2",
    37: b"feature",
}

# Dictionary which contains short message type ID for the P2P message
MSGTYPE_TO_SHORTID = {msgtype: shortid for shortid, msgtype in SHORTID.items()}


def ser_negotiation_packet(features):
    """Serialize (header, payload) pairs into the contents of a negotiation packet."""
    return b"".join(ser_compact_size(1 + len(payload)) + bytes([header]) + payload for header, payload in features)


def parse_negotiation_packet(contents):
    """Return a dict mapping headers to payloads in order of appearance, or None if `contents` cannot be parsed."""
    features = {}
    pos = 0
    while pos < len(contents):
        # Read a minimally encoded CompactSize.
        length = contents[pos]
        pos += 1
        if length >= 0xfd:
            size, minimum = {0xfd: (2, 0xfd), 0xfe: (4, 0x10000), 0xff: (8, 0x100000000)}[length]
            if size > len(contents) - pos:
                return None
            length = int.from_bytes(contents[pos:pos + size], 'little')
            pos += size
            if length < minimum:
                return None
        # The length covers the header as well as the payload.
        if length == 0 or length > len(contents) - pos:
            return None
        header, payload = contents[pos], contents[pos + 1:pos + length]
        pos += length
        # Only the first occurrence of a header counts.
        if header not in features:
            features[header] = payload
    return features


class TransportFeature:
    """A transport feature that an EncryptedP2PState negotiates in its version packet.

    The responder advertises its features and the initiator selects from them. A feature is negotiated if it is
    in both version packets. Negotiated features can exchange feature packets before any P2P message is sent.
    """
    header = None  # 1 to 255
    incompatible = ()  # headers of the features this one cannot be negotiated together with

    def get_advertisement(self):
        """(Responder) Returns the payload to advertise the feature with."""
        return b""

    def process_advertisement(self, payload):
        """(Initiator) Returns the payload to select the advertised feature with, or None to not select it."""
        return b""

    def process_selection(self, payload):
        """(Responder) Returns whether the feature can be performed with the payload it was selected with."""
        return True

    def get_feature_packets(self):
        """Returns the contents, without header, of the feature packets to send now."""
        return []

    def process_feature_packet(self, data):
        """Returns whether the received feature packet, given without header, is one that was expected."""
        return False

    def is_complete(self):
        """Returns whether all feature packets of the feature have been sent and received."""
        return True


class EncryptedP2PState:
    """A class for managing the state when v2 P2P protocol is used. Performs initial v2 handshake and encrypts/decrypts
    P2P messages. P2PConnection uses an object of this class.


    Args:
        initiating (bool): defines whether the P2PConnection is an initiator or responder.
            - initiating = True for inbound connections in the test framework   [TestNode <------- P2PConnection]
            - initiating = False for outbound connections in the test framework [TestNode -------> P2PConnection]

        net (string): chain used (regtest, signet etc..)

    Methods:
        perform an advanced form of diffie-hellman handshake to instantiate the encrypted transport. before exchanging
        any P2P messages, 2 nodes perform this handshake in order to determine a shared secret that is unique to both
        of them and use it to derive keys to encrypt/decrypt P2P messages.
            - initial v2 handshakes is performed by: (see BIP324 section #overall-handshake-pseudocode)
                1. initiator using initiate_v2_handshake(), complete_handshake() and authenticate_handshake()
                2. responder using respond_v2_handshake(), complete_handshake() and authenticate_handshake()
            - initialize_v2_transport() sets various BIP324 derived keys and ciphers.
            - if `features` is set, they are negotiated in the version packets: a responder advertises them in
              complete_handshake(), and an initiator selects from the advertised ones in authenticate_handshake(),
              which also exchanges the feature packets of the negotiated features.

        encrypt/decrypt v2 P2P messages using v2_enc_packet() and v2_receive_packet().
    """
    def __init__(self, *, initiating, net):
        self.initiating = initiating  # True if initiator
        self.net = net
        self.peer = {}  # object with various BIP324 derived keys and ciphers
        self.privkey_ours = None
        self.ellswift_ours = None
        self.sent_garbage = b""
        self.received_garbage = b""
        self.received_prefix = b""  # received ellswift bytes till the first mismatch from 16 bytes v1_prefix
        self.tried_v2_handshake = False  # True when the initial handshake is over
        # stores length of packet contents to detect whether first 3 bytes (which contains length of packet contents)
        # has been decrypted. set to -1 if decryption hasn't been done yet.
        self.contents_len = -1
        self.found_garbage_terminator = False
        self.transport_version = b''  # contents of the version packet to send if there are no features to negotiate
        self.features = []  # TransportFeature objects to negotiate
        self.received_features = None  # features in the received version packet, as a dict of header to payload
        self.negotiated_features = None  # the TransportFeature objects that were negotiated, in order of selection
        self.handshake_to_send = b""  # bytes to be sent to the peer as a result of authenticate_handshake()
        # whether a version packet that does not depend on the peer's is sent along with the garbage terminator,
        # rather than once the peer's garbage terminator is received. BIP324 allows both.
        self.pipeline_version_packet = True
        self.version_to_send = None  # contents of a version packet awaiting the peer's garbage terminator

    @staticmethod
    def v2_ecdh(priv, ellswift_theirs, ellswift_ours, initiating):
        """Compute BIP324 shared secret.

        Returns:
        bytes - BIP324 shared secret
        """
        ecdh_point_x32 = ellswift_ecdh_xonly(ellswift_theirs, priv)
        if initiating:
            # Initiating, place our public key encoding first.
            return TaggedHash("bip324_ellswift_xonly_ecdh", ellswift_ours + ellswift_theirs + ecdh_point_x32)
        else:
            # Responding, place their public key encoding first.
            return TaggedHash("bip324_ellswift_xonly_ecdh", ellswift_theirs + ellswift_ours + ecdh_point_x32)

    def generate_keypair_and_garbage(self, garbage_len=None):
        """Generates ellswift keypair and 4095 bytes garbage at max"""
        self.privkey_ours, self.ellswift_ours = ellswift_create()
        if garbage_len is None:
            garbage_len = random.randrange(MAX_GARBAGE_LEN + 1)
        self.sent_garbage = random.randbytes(garbage_len)
        return self.ellswift_ours + self.sent_garbage

    def initiate_v2_handshake(self):
        """Initiator begins the v2 handshake by sending its ellswift bytes and garbage

        Returns:
        bytes - bytes to be sent to the peer when starting the v2 handshake as an initiator
        """
        return self.generate_keypair_and_garbage()

    def respond_v2_handshake(self, response):
        """Responder begins the v2 handshake by sending its ellswift bytes and garbage. However, the responder
        sends this after having received at least one byte that mismatches 16-byte v1_prefix.

        Returns:
        1. int - length of bytes that were consumed so that recvbuf can be updated
        2. bytes - bytes to be sent to the peer when starting the v2 handshake as a responder.
                 - returns b"" if more bytes need to be received before we can respond and start the v2 handshake.
                 - returns -1 to downgrade the connection to v1 P2P.
        """
        v1_prefix = MAGIC_BYTES[self.net] + b'version\x00\x00\x00\x00\x00'
        while len(self.received_prefix) < 16:
            byte = response.read(1)
            # return b"" if we need to receive more bytes
            if not byte:
                return len(self.received_prefix), b""
            self.received_prefix += byte
            if self.received_prefix[-1] != v1_prefix[len(self.received_prefix) - 1]:
                return len(self.received_prefix), self.generate_keypair_and_garbage()
        # return -1 to decide v1 only after all 16 bytes processed
        return len(self.received_prefix), -1

    def complete_handshake(self, response):
        """ Instantiates the encrypted transport and
        sends garbage terminator + optional decoy packets + transport version packet.
        Done by both initiator and responder.

        Returns:
        1. int - length of bytes that were consumed. returns 0 if all 64 bytes from ellswift haven't been received yet.
        2. bytes - bytes to be sent to the peer when completing the v2 handshake
        """
        ellswift_theirs = self.received_prefix + response.read(64 - len(self.received_prefix))
        # return b"" if we need to receive more bytes
        if len(ellswift_theirs) != 64:
            return 0, b""
        ecdh_secret = self.v2_ecdh(self.privkey_ours, ellswift_theirs, self.ellswift_ours, self.initiating)
        self.initialize_v2_transport(ecdh_secret)
        # Send garbage terminator
        msg_to_send = self.peer['send_garbage_terminator']
        # An initiator with features selects from those the responder advertises, so it can only send its version
        # packet once it has received the responder's (see authenticate_handshake()). Its garbage terminator does
        # not wait for that, as the responder may not send its version packet before it has received it.
        if not self.features or not self.initiating:
            if self.features:
                # A responder advertises its features.
                advertisement = [(feature.header, feature.get_advertisement()) for feature in self.features]
                version_contents = ser_negotiation_packet(advertisement)
            else:
                version_contents = self.transport_version
            if self.pipeline_version_packet:
                msg_to_send += self.v2_version_packet(version_contents)
            else:
                self.version_to_send = version_contents
        return 64 - len(self.received_prefix), msg_to_send

    def v2_version_packet(self, version_contents):
        """Returns optional decoy packets and a version packet with the given contents, to follow the garbage
        terminator."""
        msg_to_send = b""
        # Optionally send decoy packets after garbage terminator.
        aad = self.sent_garbage
        for decoy_content_len in [random.randint(1, 100) for _ in range(random.randint(0, 10))]:
            msg_to_send += self.v2_enc_packet(decoy_content_len * b'\x00', aad=aad, ignore=True)
            aad = b''
        # Send version packet.
        msg_to_send += self.v2_enc_packet(version_contents, aad=aad)
        return msg_to_send

    def authenticate_handshake(self, response):
        """ Ensures that the received optional decoy packets and transport version packet are authenticated.
        Negotiates features, if any, and exchanges their feature packets. Anything that is to be sent to the peer
        as a result is added to `handshake_to_send`.
        Marks the v2 handshake as complete. Done by both initiator and responder.

        Returns:
        1. int - length of bytes that were processed so that recvbuf can be updated
        2. bool - True if the authentication was successful/more bytes need to be received and False otherwise
        """
        processed_length = 0

        # Detect garbage terminator in the received bytes
        if not self.found_garbage_terminator:
            received_garbage = response[:16]
            response = response[16:]
            processed_length = len(received_garbage)
            for i in range(MAX_GARBAGE_LEN + 1):
                if received_garbage[-16:] == self.peer['recv_garbage_terminator']:
                    # Receive, decode, and ignore version packet.
                    # This includes skipping decoys and authenticating the received garbage.
                    self.found_garbage_terminator = True
                    self.received_garbage = received_garbage[:-16]
                    if self.version_to_send is not None:
                        self.handshake_to_send += self.v2_version_packet(self.version_to_send)
                        self.version_to_send = None
                    break
                else:
                    # don't update recvbuf since more bytes need to be received
                    if len(response) == 0:
                        return 0, True
                    received_garbage += response[:1]
                    processed_length += 1
                    response = response[1:]
            else:
                # disconnect since garbage terminator was not seen after 4 KiB of garbage.
                return processed_length, False

        # Process optional decoy packets, transport version packet, and feature packets of negotiated features
        while not self.tried_v2_handshake:
            length, contents = self.v2_receive_packet(response, aad=self.received_garbage)
            if length == -1:
                return processed_length, False
            elif length == 0:
                return processed_length, True
            processed_length += length
            self.received_garbage = b""
            response = response[length:]
            # decoy packets have contents = None. v2 handshake is complete only when version packet
            # (can be empty with contents = b"") with contents != None is received, and the negotiated
            # features, if any, are complete.
            if contents is None:
                continue
            if self.received_features is None:
                self.process_version_packet(contents)
            else:
                self.process_feature_packet(contents)
        return processed_length, True

    def process_version_packet(self, contents):
        """Negotiates features based on the received version packet: an initiator selects from the features which
        the responder advertised in it, and a responder learns which of its features the initiator selected."""
        self.received_features = parse_negotiation_packet(contents)
        assert self.received_features is not None
        self.negotiated_features = []
        selection = []
        for header, payload in self.received_features.items():
            feature = next((f for f in self.features if f.header == header), None)
            incompatible = feature is not None and any(
                header in f.incompatible or f.header in feature.incompatible for f in self.negotiated_features)
            if self.initiating:
                # Unsupported features are ignored, and so are those incompatible with an earlier selected one.
                if feature is None or incompatible:
                    continue
                selection_payload = feature.process_advertisement(payload)
                if selection_payload is None:
                    continue
                selection.append((header, selection_payload))
            else:
                # TestNode only selects features that were advertised to it, and that are compatible.
                assert feature is not None
                assert not incompatible
                assert feature.process_selection(payload)
            self.negotiated_features.append(feature)
        if self.features and self.initiating:
            self.handshake_to_send += self.v2_version_packet(ser_negotiation_packet(selection))
        self.continue_features()

    def process_feature_packet(self, contents):
        """Hands a received feature packet to the negotiated feature whose header it starts with."""
        assert len(contents) > 0
        feature = next((f for f in self.negotiated_features if f.header == contents[0]), None)
        assert feature is not None
        assert feature.process_feature_packet(contents[1:])
        self.continue_features()

    def continue_features(self):
        """Queues the feature packets which negotiated features are ready to send. The v2 handshake is complete
        once every negotiated feature is."""
        for feature in self.negotiated_features:
            for data in feature.get_feature_packets():
                self.handshake_to_send += self.v2_enc_packet(bytes([feature.header]) + data)
        if all(feature.is_complete() for feature in self.negotiated_features):
            self.tried_v2_handshake = True

    def initialize_v2_transport(self, ecdh_secret):
        """Sets the peer object with various BIP324 derived keys and ciphers."""
        peer = {}
        salt = b'bitcoin_v2_shared_secret' + MAGIC_BYTES[self.net]
        for name in ('initiator_L', 'initiator_P', 'responder_L', 'responder_P', 'garbage_terminators', 'session_id'):
            peer[name] = hkdf_sha256(salt=salt, ikm=ecdh_secret, info=name.encode('utf-8'), length=32)
        if self.initiating:
            self.peer['send_L'] = FSChaCha20(peer['initiator_L'])
            self.peer['send_P'] = FSChaCha20Poly1305(peer['initiator_P'])
            self.peer['send_garbage_terminator'] = peer['garbage_terminators'][:16]
            self.peer['recv_L'] = FSChaCha20(peer['responder_L'])
            self.peer['recv_P'] = FSChaCha20Poly1305(peer['responder_P'])
            self.peer['recv_garbage_terminator'] = peer['garbage_terminators'][16:]
        else:
            self.peer['send_L'] = FSChaCha20(peer['responder_L'])
            self.peer['send_P'] = FSChaCha20Poly1305(peer['responder_P'])
            self.peer['send_garbage_terminator'] = peer['garbage_terminators'][16:]
            self.peer['recv_L'] = FSChaCha20(peer['initiator_L'])
            self.peer['recv_P'] = FSChaCha20Poly1305(peer['initiator_P'])
            self.peer['recv_garbage_terminator'] = peer['garbage_terminators'][:16]
        self.peer['session_id'] = peer['session_id']

    def v2_enc_packet(self, contents, aad=b'', ignore=False):
        """Encrypt a BIP324 packet.

        Returns:
        bytes - encrypted packet contents
        """
        assert len(contents) <= 2**24 - 1
        header = (ignore << IGNORE_BIT_POS).to_bytes(HEADER_LEN, 'little')
        plaintext = header + contents
        aead_ciphertext = self.peer['send_P'].encrypt(aad, plaintext)
        enc_plaintext_len = self.peer['send_L'].crypt(len(contents).to_bytes(LENGTH_FIELD_LEN, 'little'))
        return enc_plaintext_len + aead_ciphertext

    def v2_receive_packet(self, response, aad=b''):
        """Decrypt a BIP324 packet

        Returns:
        1. int - number of bytes consumed (or -1 if error)
        2. bytes - contents of decrypted non-decoy packet if any (or None otherwise)
        """
        if self.contents_len == -1:
            if len(response) < LENGTH_FIELD_LEN:
                return 0, None
            enc_contents_len = response[:LENGTH_FIELD_LEN]
            self.contents_len = int.from_bytes(self.peer['recv_L'].crypt(enc_contents_len), 'little')
        response = response[LENGTH_FIELD_LEN:]
        if len(response) < HEADER_LEN + self.contents_len + CHACHA20POLY1305_EXPANSION:
            return 0, None
        aead_ciphertext = response[:HEADER_LEN + self.contents_len + CHACHA20POLY1305_EXPANSION]
        plaintext = self.peer['recv_P'].decrypt(aad, aead_ciphertext)
        if plaintext is None:
            return -1, None  # disconnect
        header = plaintext[:HEADER_LEN]
        length = LENGTH_FIELD_LEN + HEADER_LEN + self.contents_len + CHACHA20POLY1305_EXPANSION
        self.contents_len = -1
        return length, None if (header[0] & (1 << IGNORE_BIT_POS)) else plaintext[HEADER_LEN:]


class TestFrameworkV2P2P(unittest.TestCase):
    def test_negotiation_packet(self):
        def parse(hex_contents):
            return parse_negotiation_packet(bytes.fromhex(hex_contents))

        # An empty negotiation packet is what BIP324 nodes send as version packet.
        self.assertEqual(parse(""), {})
        # Payloads can be empty.
        self.assertEqual(parse("0101"), {1: b""})
        self.assertEqual(parse("03f0aabb"), {240: b"\xaa\xbb"})
        # Features are returned in order of appearance, whatever their header.
        self.assertEqual(list(parse("02050a" "0100" "0103").items()), [(5, b"\x0a"), (0, b""), (3, b"")])
        # Only the first occurrence of a header counts.
        self.assertEqual(parse("0207aa" "0102" "0207bb" "0107"), {7: b"\xaa", 2: b""})
        # The length covers the header, so it cannot be zero.
        self.assertIsNone(parse("00"))
        self.assertIsNone(parse("0101" "00"))
        # The length cannot exceed what remains.
        self.assertIsNone(parse("01"))
        self.assertIsNone(parse("0201"))
        self.assertIsNone(parse("0101" "0302aa"))
        self.assertIsNone(parse("0101" "0201"))
        # Truncated lengths.
        self.assertIsNone(parse("fd"))
        self.assertIsNone(parse("fdfd"))
        self.assertIsNone(parse("fe000001"))
        self.assertIsNone(parse("ff00000000010000"))
        # Lengths have to be minimally encoded.
        self.assertIsNone(parse("fd0100" "01"))
        self.assertIsNone(parse("fdfc00" + "00" * 252))
        self.assertIsNone(parse("feffff0000" + "00" * 65535))
        self.assertIsNone(parse("ff0100000000000000" "01"))
        # 252 is the largest length with a 1-byte encoding, 253 the smallest with a 3-byte one, and 65536 the
        # smallest with a 5-byte one.
        for length, encoded_length in [(252, "fc"), (253, "fdfd00"), (65536, "fe00000100")]:
            features = [(9, bytes(length - 1))]
            contents = ser_negotiation_packet(features)
            self.assertEqual(contents.hex(), encoded_length + "09" + "00" * (length - 1))
            self.assertEqual(list(parse_negotiation_packet(contents).items()), features)

        features = [(240, b"\xaa\xbb"), (1, b""), (9, bytes(252))]
        self.assertEqual(list(parse_negotiation_packet(ser_negotiation_packet(features)).items()), features)
