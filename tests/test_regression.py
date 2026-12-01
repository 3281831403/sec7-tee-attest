"""Regression tests mapping each complaint item in the README to a check."""

from __future__ import annotations

import pytest

from teeattest import (
    advance_attest,
    check_nonce,
    check_ueid,
    claim_epoch,
    open_attest,
    parse_token,
    policy_allows,
    verify_freshness,
    verify_token,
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


def token(over=None, alg="ES256", typ="EAT", signature=None):
    data = {
        "header": {"alg": alg, "typ": typ},
        "claims": claims(**(over or {})),
        "signature": signature if signature is not None else "cd" * 64,
    }
    return data


def policy(**over):
    base = {"alg": ["ES256", "EdDSA"], "security_level": [2, 3]}
    base.update(over)
    return base


# --- token shape ---------------------------------------------------------

def test_all_allowed_algorithms_pass():
    for alg in ("ES256", "ES384", "EdDSA", "RS256"):
        assert parse_token(token(alg=alg))["header"]["alg"] == alg


@pytest.mark.parametrize("bad_alg", ["none", "HS256", "ES512", "es256", "es384",
                                     "eddsa", "rs256", "", None, 256])
def test_algorithm_allow_list_is_case_sensitive(bad_alg):
    with pytest.raises(ValueError):
        parse_token(token(alg=bad_alg))


@pytest.mark.parametrize("bad_typ", ["eat", " Eat", "EAT ", "jwt", "", None, 7])
def test_type_must_be_exactly_eat(bad_typ):
    with pytest.raises(ValueError):
        parse_token(token(typ=bad_typ))


def test_header_claims_signature_are_all_required():
    base = token()
    with pytest.raises(ValueError):
        parse_token({k: v for k, v in base.items() if k != "header"})
    with pytest.raises(ValueError):
        parse_token({k: v for k, v in base.items() if k != "claims"})
    with pytest.raises(ValueError):
        parse_token({k: v for k, v in base.items() if k != "signature"})


@pytest.mark.parametrize("bad_sig", ["", "ab", "CD" * 64, "xy" * 64, "a" * 127,
                                     "ab" * 63, "ab" * 257])
def test_signature_is_lowercase_hex_between_64_and_256_bytes(bad_sig):
    with pytest.raises(ValueError):
        parse_token(token(signature=bad_sig))


@pytest.mark.parametrize("good_sig", ["ab" * 64, "cd" * 256, "01" * 100])
def test_signature_boundary_lengths_pass(good_sig):
    assert parse_token(token(signature=good_sig))


@pytest.mark.parametrize("missing", ["iat", "exp", "eat_nonce", "ueid", "sec_level"])
def test_five_claims_are_required(missing):
    data = token()
    del data["claims"][missing]
    with pytest.raises(ValueError):
        parse_token(data)


# --- epoch claims --------------------------------------------------------

@pytest.mark.parametrize("field", ["iat", "exp", "nbf"])
def test_timestamps_must_be_non_negative_integers(field):
    bad = claims(**{field: -1})
    with pytest.raises(ValueError):
        claim_epoch(bad)
    bad_bool = claims(**{field: True})
    with pytest.raises(ValueError):
        claim_epoch(bad_bool)
    bad_str = claims(**{field: "1000"})
    with pytest.raises(ValueError):
        claim_epoch(bad_str)


def test_exp_must_be_strictly_later_than_iat():
    with pytest.raises(ValueError):
        claim_epoch(claims(exp=1000))


def test_nbf_must_not_be_later_than_iat():
    with pytest.raises(ValueError):
        claim_epoch(claims(nbf=1001))
    assert claim_epoch(claims(nbf=900))["nbf"] == 900


def test_missing_nbf_defaults_to_iat():
    data = claims()
    del data["nbf"]
    assert claim_epoch(data)["nbf"] == 1000


# --- nonce and ueid ------------------------------------------------------

@pytest.mark.parametrize("bad_nonce", ["", "abcdef0", "ABCDEF01", "zz" * 8,
                                       "ab" * 65, "a" * 15])
def test_caller_nonce_is_lowercase_hex_8_to_64_bytes(bad_nonce):
    with pytest.raises(ValueError):
        check_nonce(claims(), bad_nonce)


def test_nonce_compare_is_byte_for_byte_not_prefix():
    # same prefix, different tail: must fail
    longer = NONCE + "11"
    with pytest.raises(ValueError):
        check_nonce(claims(eat_nonce=longer), NONCE)
    shorter = NONCE[:-2]
    with pytest.raises(ValueError):
        check_nonce(claims(eat_nonce=shorter), NONCE)
    with pytest.raises(ValueError):
        check_nonce(claims(eat_nonce=NONCE.upper()), NONCE)
    assert check_nonce(claims(), NONCE) is True


def test_ueid_is_lowercase_hex_16_to_64_bytes():
    assert check_ueid(claims(ueid="ab" * 16))
    assert check_ueid(claims(ueid="ab" * 64))
    with pytest.raises(ValueError):
        check_ueid(claims(ueid="ab" * 15))
    with pytest.raises(ValueError):
        check_ueid(claims(ueid="ab" * 65))
    with pytest.raises(ValueError):
        check_ueid(claims(ueid="AB" * 16))


# --- freshness -----------------------------------------------------------

def test_freshness_uses_skew_for_nbf_iat_and_exp():
    # nbf within skew
    ok = claims(iat=1010, nbf=1010, exp=2000)
    assert verify_freshness(ok, 1000, skew=10)
    late = claims(iat=1011, nbf=1011, exp=2000)
    with pytest.raises(ValueError):
        verify_freshness(late, 1000, skew=10)
    # iat in the future beyond skew
    with pytest.raises(ValueError):
        verify_freshness(claims(iat=1011, nbf=1000, exp=2000), 1000, skew=10)
    # now strictly before exp + skew: equality expires
    with pytest.raises(ValueError):
        verify_freshness(claims(exp=1010), 1070, skew=60)
    assert verify_freshness(claims(exp=1010), 1069, skew=60)


def test_negative_skew_is_rejected():
    with pytest.raises(ValueError):
        verify_freshness(claims(), 1000, skew=-1)


# --- policy --------------------------------------------------------------

def test_unknown_policy_keys_are_rejected():
    with pytest.raises(ValueError):
        policy_allows(claims(), policy(extra=1))


def test_security_level_must_be_in_allowed_set():
    assert policy_allows(claims(sec_level=3), policy()) is True
    with pytest.raises(ValueError):
        policy_allows(claims(sec_level=1), policy())


def test_debug_flag_true_is_rejected_even_as_boolean():
    with pytest.raises(ValueError):
        policy_allows(claims(dbg=True), policy())
    # strings and missing flags are not "true" debug bits
    assert policy_allows(claims(dbg="true"), policy()) is True
    data = claims()
    del data["dbg"]
    assert policy_allows(data, policy()) is True


def test_policy_alg_gate_rejects_other_algorithms():
    good = verify_token(token(alg="EdDSA"), NONCE, 1000, policy())
    assert good["accepted"] is True
    with pytest.raises(ValueError):
        verify_token(token(alg="RS256"), NONCE, 1000, policy())


# --- pipeline ------------------------------------------------------------

def _drive(session):
    for stage in ("parsed", "nonce", "claims", "accepted"):
        session = advance_attest(session, stage)
    return session


def test_happy_path_reaches_accepted():
    session = open_attest(token(), NONCE, 1000, policy())
    session = _drive(session)
    assert session["stage"] == "accepted"
    assert session["accepted"] is True


def test_stage_skips_backward_and_repeat_are_all_errors():
    session = open_attest(token(), NONCE, 1000, policy())
    with pytest.raises(ValueError):
        advance_attest(session, "accepted")  # skip
    with pytest.raises(ValueError):
        advance_attest(session, "received")  # backward / repeat
    parsed = advance_attest(session, "parsed")
    with pytest.raises(ValueError):
        advance_attest(parsed, "parsed")  # repeat
    with pytest.raises(ValueError):
        advance_attest(parsed, "claims")  # skip over nonce
    with pytest.raises(ValueError):
        advance_attest(parsed, "received")  # backward


def test_failure_keeps_the_session_in_its_prior_shape():
    session = open_attest(token(over={"eat_nonce": "00" * 12}), NONCE, 1000, policy())
    parsed = advance_attest(session, "parsed")
    snapshot = dict(parsed)
    with pytest.raises(ValueError):
        advance_attest(parsed, "nonce")
    assert parsed["stage"] == snapshot["stage"] == "parsed"
    assert parsed["accepted"] == snapshot["accepted"] is False
    assert parsed == snapshot


def test_failed_claim_stage_does_not_advance_session():
    # ueid too short -> claims stage fails, session stays at nonce
    data = token(over={"ueid": "ab" * 15})
    session = open_attest(data, NONCE, 1000, policy())
    session = advance_attest(session, "parsed")
    session = advance_attest(session, "nonce")
    with pytest.raises(ValueError):
        advance_attest(session, "claims")
    assert session["stage"] == "nonce"
    assert session["epochs"] is None


def test_unknown_stage_name_is_rejected():
    session = open_attest(token(), NONCE, 1000, policy())
    with pytest.raises(ValueError):
        advance_attest(session, "nope")


# --- determinism ---------------------------------------------------------

def test_same_token_at_same_moment_has_one_verdict():
    data = token()
    first = verify_token(data, NONCE, 1000, policy())
    for _ in range(5):
        again = verify_token(data, NONCE, 1000, policy())
        assert again == first
    # and the staged pipeline reaches the same verdict independently
    left = _drive(open_attest(data, NONCE, 1000, policy()))
    right = _drive(open_attest(data, NONCE, 1000, policy()))
    assert left["stage"] == right["stage"] == "accepted"
    assert left["accepted"] == right["accepted"] is True


def test_rejected_token_is_rejected_every_time():
    data = token(alg="RS256")
    for _ in range(3):
        with pytest.raises(ValueError):
            verify_token(data, NONCE, 1000, policy())
