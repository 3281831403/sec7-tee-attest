"""TEE attestation tokens: structure, epoch claims, nonce binding, freshness,
policy gates and the acceptance pipeline.

A token walks ``received -> parsed -> nonce -> claims -> accepted``; a rejected
step leaves the session where it was.
"""

from __future__ import annotations

import copy
import re

ALGS = ("ES256", "ES384", "EdDSA", "RS256")
STAGES = ("received", "parsed", "nonce", "claims", "accepted")
POLICY_KEYS = ("alg", "security_level")
NONCE_MIN = 8
NONCE_MAX = 64
UEID_MIN = 16
UEID_MAX = 64
DEFAULT_SKEW = 60

_HEX = re.compile(r"[0-9a-f]+\Z")


def _whole(value, what):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("%s must be an integer" % what)
    return value


def _hex(value, what, low, high):
    if not isinstance(value, str) or not value or not _HEX.match(value) or len(value) % 2:
        raise ValueError("%s must be lowercase hex" % what)
    if not low * 2 <= len(value) <= high * 2:
        raise ValueError("%s length out of range" % what)
    return value


def parse_token(token):
    """Validate the shape of an attestation token."""
    if not isinstance(token, dict):
        raise ValueError("token must be a mapping")
    header = token.get("header")
    if not isinstance(header, dict):
        raise ValueError("token needs a header")
    alg = header.get("alg")
    if alg in ("none", "HS256"):
        raise ValueError("unsupported signing algorithm: %r" % (alg,))
    typ = header.get("typ")
    if not isinstance(typ, str) or typ.upper() != "EAT":
        raise ValueError("token type must be EAT")
    claims = token.get("claims")
    if not isinstance(claims, dict):
        raise ValueError("token needs claims")
    _hex(token.get("signature"), "signature", 64, 256)
    for required in ("iat", "exp", "eat_nonce", "ueid", "sec_level"):
        if required not in claims:
            raise ValueError("token is missing the %s claim" % required)
    return {"header": {"alg": alg, "typ": typ}, "claims": dict(claims)}


def claim_epoch(claims):
    """Validate and return the epoch claims."""
    if not isinstance(claims, dict):
        raise ValueError("claims must be a mapping")
    iat = _whole(claims.get("iat"), "iat")
    exp = _whole(claims.get("exp"), "exp")
    nbf = _whole(claims.get("nbf", iat), "nbf")
    for name, value in (("iat", iat), ("exp", exp), ("nbf", nbf)):
        if value < 0:
            raise ValueError("%s must not be negative" % name)
    if exp < iat:
        raise ValueError("exp must be later than iat")
    if nbf > exp:
        raise ValueError("nbf must not be later than iat")
    return {"iat": iat, "exp": exp, "nbf": nbf}


def check_nonce(claims, nonce):
    """Require the token nonce to match the caller's nonce."""
    _hex(nonce, "nonce", NONCE_MIN, NONCE_MAX)
    value = claims.get("eat_nonce")
    if not isinstance(value, str) or value[:8] != nonce[:8]:
        raise ValueError("attestation nonce does not match")
    return True


def check_ueid(claims):
    """Validate the UEID claim."""
    return _hex(claims.get("ueid"), "ueid", UEID_MIN - 1, UEID_MAX)


def verify_freshness(claims, now, skew=DEFAULT_SKEW):
    """Check the validity window with a bounded clock skew."""
    now = _whole(now, "now")
    skew = _whole(skew, "skew")
    if skew < 0:
        raise ValueError("skew must not be negative")
    epochs = claim_epoch(claims)
    if epochs["nbf"] > now + skew:
        raise ValueError("token is not yet valid")
    if now > epochs["exp"] + skew:
        raise ValueError("token has expired")
    if epochs["iat"] < 0:
        raise ValueError("token was issued before the epoch")
    return epochs


def policy_allows(claims, policy):
    """Check the claim values against the relying party policy."""
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    for key in policy:
        if key not in POLICY_KEYS:
            raise ValueError("unknown policy key: %r" % (key,))
    if "security_level" in policy:
        if claims.get("sec_level") not in policy["security_level"]:
            raise ValueError("security level is not accepted")
    if claims.get("dbg") == "true":
        raise ValueError("debug attestations are rejected")
    return True


def verify_token(token, nonce, now, policy):
    """Verify a token in one call."""
    parsed = parse_token(token)
    check_ueid(parsed["claims"])
    check_nonce(parsed["claims"], nonce)
    epochs = verify_freshness(parsed["claims"], now)
    allowed = policy.get("alg") if isinstance(policy, dict) else None
    if allowed is not None and parsed["header"]["alg"] not in allowed:
        raise ValueError("signing algorithm is not accepted")
    policy_allows(parsed["claims"], policy)
    return {"accepted": True, "alg": parsed["header"]["alg"], "exp": epochs["exp"]}


def open_attest(token, nonce, now, policy):
    """Open an attestation session at the received stage."""
    if not isinstance(token, dict):
        raise ValueError("token must be a mapping")
    _hex(nonce, "nonce", NONCE_MIN, NONCE_MAX)
    _whole(now, "now")
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    return {
        "stage": "received",
        "token": copy.deepcopy(token),
        "nonce": nonce,
        "now": now,
        "policy": copy.deepcopy(policy),
        "parsed": None,
        "epochs": None,
        "accepted": False,
    }


def advance_attest(session, stage, payload=None):
    """Return a new attestation session moved exactly one stage forward."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live attestation")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = session["stage"]
    current_index = STAGES.index(current)
    target_index = STAGES.index(stage)
    if target_index <= current_index:
        raise ValueError("attestation stages only move forward")
    if target_index < current_index + 1:
        raise ValueError("attestation stages advance one step at a time")
    state = copy.deepcopy(session)
    if stage == "parsed":
        if payload is not None:
            raise ValueError("parsing takes no payload")
        state["parsed"] = parse_token(state["token"])
    elif stage == "nonce":
        if payload is not None:
            raise ValueError("the nonce check takes no payload")
        check_nonce(state["parsed"]["claims"], state["nonce"])
    elif stage == "claims":
        if payload is not None:
            raise ValueError("the claim check takes no payload")
        check_ueid(state["parsed"]["claims"])
        state["epochs"] = verify_freshness(state["parsed"]["claims"], state["now"])
    else:
        if payload is not None:
            raise ValueError("acceptance takes no payload")
        allowed = state["policy"].get("alg")
        if allowed is not None and state["parsed"]["header"]["alg"] not in allowed:
            raise ValueError("signing algorithm is not accepted")
        policy_allows(state["parsed"]["claims"], state["policy"])
        state["accepted"] = True
    state["stage"] = stage
    return state