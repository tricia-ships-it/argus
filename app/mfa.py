"""
mfa.py, time-based one-time passwords (TOTP) for Argus multi-factor auth.

Pure standard library, so it works fully offline with nothing to install. This
is the RFC 6238 algorithm (the same one Google Authenticator, Authy, Microsoft
Authenticator and 1Password use), SHA1, 30-second step, 6 digits.

A user enrols once by scanning a QR code (or typing the secret) into their
authenticator app, then enters the 6-digit code at login. Backup codes cover a
lost phone. Secrets live in the database; losing the database would let someone
mint codes, so the database stays on the trusted host like every other secret.
"""
import base64
import hashlib
import hmac
import io
import os
import re
import secrets
import struct
import time

ISSUER = "Argus"
STEP = 30
DIGITS = 6


def random_base32(length=32):
    """A new shared secret, base32 with no padding (what authenticator apps take)."""
    raw = secrets.token_bytes((length * 5) // 8 + 1)
    return base64.b32encode(raw).decode("ascii").rstrip("=")[:length]


def _code_at(secret_b32, counter):
    key = base64.b32decode(_pad(secret_b32).upper())
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    bincode = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(bincode % (10 ** DIGITS)).zfill(DIGITS)


def _pad(secret_b32):
    s = secret_b32.strip().replace(" ", "").upper()
    return s + "=" * ((8 - len(s) % 8) % 8)


def totp(secret_b32, for_time=None):
    """The current 6-digit code for a secret."""
    if for_time is None:
        for_time = time.time()
    return _code_at(secret_b32, int(for_time // STEP))


def verify(secret_b32, code, for_time=None, window=1):
    """True if `code` matches, allowing +/- `window` steps for clock drift.
    Compared in constant time."""
    if not code:
        return False
    code = re.sub(r"\s+", "", str(code))
    if not re.fullmatch(r"\d{%d}" % DIGITS, code):
        return False
    if for_time is None:
        for_time = time.time()
    counter = int(for_time // STEP)
    for drift in range(-window, window + 1):
        if hmac.compare_digest(_code_at(secret_b32, counter + drift), code):
            return True
    return False


def otpauth_uri(secret_b32, account, issuer=ISSUER):
    """The otpauth:// URI an authenticator app reads from a QR code."""
    from urllib.parse import quote
    label = quote(f"{issuer}:{account}", safe=":")
    return (f"otpauth://totp/{label}?secret={secret_b32}"
            f"&issuer={quote(issuer)}&algorithm=SHA1&digits={DIGITS}&period={STEP}")


def gen_backup_codes(n=10):
    """One-time backup codes, shown once. Format xxxx-xxxx."""
    out = []
    for _ in range(n):
        raw = "".join(secrets.choice("23456789abcdefghjkmnpqrstuvwxyz") for _ in range(8))
        out.append(f"{raw[:4]}-{raw[4:]}")
    return out


def normalise_backup(code):
    return re.sub(r"[^0-9a-z]", "", (code or "").lower())


def qr_svg(uri):
    """An SVG QR code for the otpauth URI, or None if the optional qrcode
    package isn't installed. Manual key entry always works without it."""
    try:
        import qrcode
        import qrcode.image.svg as svg
        img = qrcode.make(uri, image_factory=svg.SvgPathImage, box_size=10, border=2)
        buf = io.BytesIO()
        img.save(buf)
        return buf.getvalue().decode("utf-8")
    except Exception:
        return None


def grouped(secret_b32, size=4):
    """The secret split into groups, easier to type by hand."""
    return " ".join(secret_b32[i:i + size] for i in range(0, len(secret_b32), size))


if __name__ == "__main__":
    # RFC 6238 test vector: ASCII seed "12345678901234567890" (SHA1).
    seed = base64.b32encode(b"12345678901234567890").decode()
    assert totp(seed, for_time=59) == "287082", totp(seed, for_time=59)
    assert totp(seed, for_time=1111111109) == "081804", totp(seed, for_time=1111111109)
    # verify accepts the right code and the drift window, rejects wrong/old
    assert verify(seed, "287082", for_time=59)
    assert verify(seed, "287082", for_time=59 + STEP)      # +1 step drift
    assert not verify(seed, "287082", for_time=59 + 3 * STEP)
    assert not verify(seed, "000000", for_time=59)
    assert not verify(seed, "28708", for_time=59)          # wrong length
    # a fresh secret round-trips
    s = random_base32()
    assert verify(s, totp(s))
    assert len(gen_backup_codes(10)) == 10
    assert normalise_backup("ABcd-1234") == "abcd1234"
    uri = otpauth_uri("JBSWY3DPEHPK3PXP", "tricia")
    assert uri.startswith("otpauth://totp/Argus:tricia?secret=JBSWY3DPEHPK3PXP")
    print("mfa self-tests passed")
