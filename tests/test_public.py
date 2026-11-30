"""Public contract tests for TEE attestation tokens."""

from __future__ import annotations

import pytest

from teeattest import (
    advance_attest,
    check_nonce,
    claim_epoch,
    open_attest,
    parse_token,
    verify_freshness,
)

NONCE = "aabbccdd999999993344"


def claims(**over):
    base = {
        "iat": 1000,
        "exp": 1300,
        "nbf": 1000,
        "eat_nonce": NONCE,
        "ueid": "ab" * 32,
        "sec_level": 2,
        "dbg": False,
    }
    base.update(over)
    return base


def token(over=None, alg="ES256", typ="EAT"):
    return {
        "header": {"alg": alg, "typ": typ},
        "claims": claims(**(over or {})),
        "signature": "cd" * 64,
    }


def policy(**over):
    base = {"alg": ["ES256", "EdDSA"], "security_level": [2, 3]}
    base.update(over)
    return base


def test_token_headers_are_allow_listed() -> None:
    assert parse_token(token())["header"] == {"alg": "ES256", "typ": "EAT"}
    with pytest.raises(ValueError):
        parse_token(token(alg="none"))
    with pytest.raises(ValueError):
        parse_token(token(typ="eat"))


def test_epoch_claims_are_ordered() -> None:
    assert claim_epoch(claims())["exp"] == 1300
    with pytest.raises(ValueError):
        claim_epoch(claims(exp=1000))
    with pytest.raises(ValueError):
        claim_epoch(claims(nbf=1200))


def test_nonce_binding_is_exact() -> None:
    assert check_nonce(claims(), NONCE) is True
    with pytest.raises(ValueError):
        check_nonce(claims(eat_nonce="aabbccdd99999999"), NONCE)
    with pytest.raises(ValueError):
        check_nonce(claims(eat_nonce="1122334455667788"), NONCE)


def test_freshness_window_is_bounded() -> None:
    assert verify_freshness(claims(), 1000)["exp"] == 1300
    with pytest.raises(ValueError):
        verify_freshness(claims(iat=900, nbf=900, exp=1000), 1060)
    with pytest.raises(ValueError):
        verify_freshness(claims(iat=2000, exp=3000), 1000)


def test_attestation_stages_run_in_order() -> None:
    session = open_attest(token(), NONCE, 1000, policy())
    with pytest.raises(ValueError):
        advance_attest(session, "accepted")
    assert session["stage"] == "received"
    parsed = advance_attest(session, "parsed")
    assert parsed["parsed"]["header"]["alg"] == "ES256"
    with pytest.raises(ValueError):
        advance_attest(parsed, "parsed")
    assert parsed["stage"] == "parsed"