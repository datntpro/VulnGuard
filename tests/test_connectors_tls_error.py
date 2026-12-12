"""Strict X.509 rejections (Python 3.13 defaults) are explained to the user; verification is never relaxed."""
import ssl

from scanner.connectors.base import describe_error


def _verify_error(message):
    e = ssl.SSLCertVerificationError(1, f"[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: {message}")
    e.verify_message = message
    return e


def test_strict_reason_says_strict_x509_and_points_to_docs():
    out = describe_error(_verify_error("Missing Authority Key Identifier"))
    assert "does not meet strict X.509 rules" in out
    assert "Missing Authority Key Identifier" in out and "Troubleshooting" in out


def test_wrapped_error_is_found_through_the_cause_chain():
    try:
        try:
            raise _verify_error("CA cert does not include key usage extension")
        except ssl.SSLError as inner:
            raise RuntimeError("connect failed") from inner
    except RuntimeError as outer:
        assert "strict X.509" in describe_error(outer)


def test_untrusted_issuer_is_reported_without_strict_claim():
    out = describe_error(_verify_error("self-signed certificate in certificate chain"))
    assert "verification failed" in out and "strict X.509" not in out


def test_other_errors_pass_through():
    assert describe_error(ValueError("boom")) == "boom"
