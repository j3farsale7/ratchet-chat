"""Independent reference implementation of the RatchetChat v1 protocol.

Written separately from the JavaScript code, from the protocol description in
docs/protocol.md, on top of the Python `cryptography` package (OpenSSL). The
interop tests run this as a subprocess and make it talk to the JavaScript
implementation in both directions. If the two disagree on any detail of the
key schedule, the AAD, the header layout or the padding, decryption fails.

Run as a JSON-lines server on stdin/stdout:
    python3 ref/ratchet_ref.py
"""

import base64
import hashlib
import hmac
import json
import struct
import sys

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

LABEL = b"RatchetChat-v1"
INFO_X3DH = LABEL + b" X3DH"
INFO_ROOT = LABEL + b" Root"
INFO_MSG = LABEL + b" Message"
SPK_LABEL = LABEL + b" SPK"
PAD_BLOCK = 64
MAX_SKIP = 1000


class RefError(Exception):
    pass


def b64e(b):
    return base64.b64encode(b).decode()


def b64d(s):
    return base64.b64decode(s, validate=True)


def raw(pub):
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def dh(priv, pub_bytes):
    out = priv.exchange(X25519PublicKey.from_public_bytes(pub_bytes))
    if out == bytes(32):
        raise RefError("zero DH output")
    return out


def hkdf(ikm, salt, info, n):
    return HKDF(algorithm=hashes.SHA256(), length=n, salt=salt, info=info).derive(ikm)


def kdf_rk(rk, dh_out):
    o = hkdf(dh_out, rk, INFO_ROOT, 64)
    return o[:32], o[32:]


def kdf_ck(ck):
    """Returns (next chain key, message key)."""
    return hmac.new(ck, b"\x02", hashlib.sha256).digest(), hmac.new(ck, b"\x01", hashlib.sha256).digest()


def pad(pt):
    n = (len(pt) // PAD_BLOCK + 1) * PAD_BLOCK
    return pt + b"\x80" + bytes(n - len(pt) - 1)


def unpad(p):
    if not p or len(p) % PAD_BLOCK:
        raise RefError("bad padding")
    s = p.rstrip(b"\x00")
    if not s or s[-1] != 0x80 or len(p) - len(s) + 1 > PAD_BLOCK:
        raise RefError("bad padding")
    return s[:-1]


def seal(mk, pt, aad):
    o = hkdf(mk, bytes(32), INFO_MSG, 44)
    return AESGCM(o[:32]).encrypt(o[32:], pad(pt), aad)


def unseal(mk, ct, aad):
    o = hkdf(mk, bytes(32), INFO_MSG, 44)
    try:
        return unpad(AESGCM(o[:32]).decrypt(o[32:], ct, aad))
    except InvalidTag:
        raise RefError("auth failed")


class Ratchet:
    def __init__(self, rk, ad):
        self.rk, self.ad = rk, ad
        self.dhs = None
        self.dhr = None
        self.cks = self.ckr = None
        self.ns = self.nr = self.pn = 0
        self.skipped = {}

    @classmethod
    def initiator(cls, sk, bob_spk, ad):
        r = cls(sk, ad)
        r.dhs = X25519PrivateKey.generate()
        r.dhr = bob_spk
        r.rk, r.cks = kdf_rk(sk, dh(r.dhs, bob_spk))
        return r

    @classmethod
    def responder(cls, sk, spk_priv, ad):
        r = cls(sk, ad)
        r.dhs = spk_priv
        return r

    def copy(self):
        c = Ratchet(self.rk, self.ad)
        c.__dict__.update(self.__dict__)
        c.skipped = dict(self.skipped)
        return c

    def encrypt(self, pt):
        if self.cks is None:
            raise RefError("cannot send yet")
        self.cks, mk = kdf_ck(self.cks)
        header = raw(self.dhs.public_key()) + struct.pack(">II", self.pn, self.ns)
        self.ns += 1
        return header, seal(mk, pt, self.ad + header)

    def decrypt(self, header, ct):
        if len(header) != 40:
            raise RefError("bad header")
        dh_pub = header[:32]
        pn, n = struct.unpack(">II", header[32:])
        aad = self.ad + header
        key = (dh_pub, n)
        if key in self.skipped:
            pt = unseal(self.skipped[key], ct, aad)
            del self.skipped[key]
            return pt
        if dh_pub != self.dhr:
            self._skip(pn)
            self.pn, self.ns, self.nr, self.dhr = self.ns, 0, 0, dh_pub
            self.rk, self.ckr = kdf_rk(self.rk, dh(self.dhs, self.dhr))
            self.dhs = X25519PrivateKey.generate()
            self.rk, self.cks = kdf_rk(self.rk, dh(self.dhs, self.dhr))
        elif n < self.nr:
            raise RefError("replay")
        self._skip(n)
        self.ckr, mk = kdf_ck(self.ckr)
        self.nr += 1
        return unseal(mk, ct, aad)

    def _skip(self, until):
        if self.ckr is None:
            return
        if until - self.nr > MAX_SKIP:
            raise RefError("too many skipped")
        while self.nr < until:
            self.ckr, mk = kdf_ck(self.ckr)
            self.skipped[(self.dhr, self.nr)] = mk
            self.nr += 1


class RefParty:
    """One user with a single session per peer (enough for interop tests)."""

    def __init__(self, n_opk=5):
        self.ik_sig = Ed25519PrivateKey.generate()
        self.ik_dh = X25519PrivateKey.generate()
        self.spk_id = 1
        self.spk = X25519PrivateKey.generate()
        self.opks = {i: X25519PrivateKey.generate() for i in range(1, n_opk + 1)}
        self.sessions = {}  # peer -> {"r": Ratchet, "pre": dict|None, "ek": bytes}

    def bundle(self, with_opk=True):
        spk_pub = raw(self.spk.public_key())
        msg = SPK_LABEL + raw(self.ik_dh.public_key()) + struct.pack(">I", self.spk_id) + spk_pub
        opk = None
        if with_opk and self.opks:
            i = min(self.opks)
            opk = {"id": i, "pub": b64e(raw(self.opks[i].public_key()))}
        return {
            "v": 1, "ik_sig": b64e(raw(self.ik_sig.public_key())), "ik_dh": b64e(raw(self.ik_dh.public_key())),
            "spk_id": self.spk_id, "spk": b64e(spk_pub), "spk_sig": b64e(self.ik_sig.sign(msg)), "opk": opk,
        }

    def start(self, peer, b):
        ik_sig, ik_dh, spk = b64d(b["ik_sig"]), b64d(b["ik_dh"]), b64d(b["spk"])
        msg = SPK_LABEL + ik_dh + struct.pack(">I", b["spk_id"]) + spk
        try:
            Ed25519PublicKey.from_public_bytes(ik_sig).verify(b64d(b["spk_sig"]), msg)
        except InvalidSignature:
            raise RefError("bad signature")
        ek = X25519PrivateKey.generate()
        dhs = dh(self.ik_dh, spk) + dh(ek, ik_dh) + dh(ek, spk)
        if b.get("opk"):
            dhs += dh(ek, b64d(b["opk"]["pub"]))
        sk = hkdf(b"\xff" * 32 + dhs, bytes(32), INFO_X3DH, 32)
        my_sig, my_dh = raw(self.ik_sig.public_key()), raw(self.ik_dh.public_key())
        ad = LABEL + my_sig + my_dh + ik_sig + ik_dh
        ek_pub = raw(ek.public_key())
        pre = {"ik_sig": b64e(my_sig), "ik_dh": b64e(my_dh), "ek": b64e(ek_pub),
               "spk_id": b["spk_id"], "opk_id": b["opk"]["id"] if b.get("opk") else None}
        self.sessions[peer] = {"r": Ratchet.initiator(sk, spk, ad), "pre": pre, "ek": ek_pub}

    def encrypt(self, peer, pt):
        s = self.sessions[peer]
        h, c = s["r"].encrypt(pt)
        env = {"v": 1, "h": b64e(h), "c": b64e(c)}
        if s["pre"]:
            env["pre"] = s["pre"]
        return env

    def decrypt(self, peer, env):
        if env.get("v") != 1:
            raise RefError("bad version")
        h, c = b64d(env["h"]), b64d(env["c"])
        s = self.sessions.get(peer)
        pre = env.get("pre")
        if pre and not (s and s["ek"] == b64d(pre["ek"])):
            s = self._respond(pre)
            r = s["r"].copy()
            pt = r.decrypt(h, c)
            if pre.get("opk_id") is not None:
                del self.opks[pre["opk_id"]]
            s["r"] = r
            self.sessions[peer] = s
            return pt
        if not s:
            raise RefError("no session")
        r = s["r"].copy()
        pt = r.decrypt(h, c)
        s["r"], s["pre"] = r, None
        return pt

    def _respond(self, pre):
        if pre["spk_id"] != self.spk_id:
            raise RefError("unknown spk")
        opk = None
        if pre.get("opk_id") is not None:
            opk = self.opks.get(pre["opk_id"])
            if opk is None:
                raise RefError("unknown opk")
        ik_sig, ik_dh, ek = b64d(pre["ik_sig"]), b64d(pre["ik_dh"]), b64d(pre["ek"])
        dhs = dh(self.spk, ik_dh) + dh(self.ik_dh, ek) + dh(self.spk, ek)
        if opk:
            dhs += dh(opk, ek)
        sk = hkdf(b"\xff" * 32 + dhs, bytes(32), INFO_X3DH, 32)
        ad = LABEL + ik_sig + ik_dh + raw(self.ik_sig.public_key()) + raw(self.ik_dh.public_key())
        return {"r": Ratchet.responder(sk, self.spk, ad), "pre": None, "ek": ek}


def serve():
    party = RefParty()
    for line in sys.stdin:
        req = json.loads(line)
        try:
            op = req["op"]
            if op == "bundle":
                res = {"bundle": party.bundle(req.get("opk", True))}
            elif op == "start":
                party.start(req["peer"], req["bundle"])
                res = {}
            elif op == "encrypt":
                res = {"env": party.encrypt(req["peer"], b64d(req["pt"]))}
            elif op == "decrypt":
                res = {"pt": b64e(party.decrypt(req["peer"], req["env"]))}
            else:
                raise RefError("unknown op")
        except (RefError, KeyError, ValueError) as e:
            res = {"error": str(e) or type(e).__name__}
        sys.stdout.write(json.dumps(res) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    serve()
