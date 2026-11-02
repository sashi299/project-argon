"""RFC 3161 Timestamp Authority (TSA) client and validator with LOCAL_HMAC fallback.

Features:
- Requests RFC 3161 DER timestamp tokens from a configured TSA endpoint (ARGON_TSA_URL) using async httpx.
- Cryptographically validates ASN.1 TimeStampResp and TSTInfo message imprint against SHA-256.
- Honest verification status: reports "IMPRINT_ONLY_UNVERIFIED_SIGNATURE" until CMS signature and
  certificate chain validation against a trusted TSA CA bundle (e.g. openssl ts -verify / rfc3161ng) is wired.
- Retains local HMAC tokens as a fallback labelled "LOCAL_HMAC" when TSA is unconfigured.
- Surfaces active timestamp provider status for compliance reporting.
"""
import os
import hmac
import hashlib
import base64
import secrets
import logging
import asyncio
import concurrent.futures
from typing import Tuple, Optional, Any
from datetime import datetime, timezone

import httpx
from asn1crypto import tsp, algos, cms

import config

log = logging.getLogger("argon.tsa")


def make_local_hmac_token(sha256: str, captured_iso: str) -> str:
    """Local HMAC token fallback signed with ARGON_AUDIT_KEY."""
    payload = f"ts|{sha256}|{captured_iso}".encode("utf-8")
    mac = hmac.new(config.audit_hmac_key(), payload, hashlib.sha256).hexdigest()
    return f"local-hmac-v1:{captured_iso}:{mac}"


def verify_local_hmac_token(sha256: str, token: Optional[str]) -> bool:
    """Verify local HMAC token."""
    if not token or not token.startswith("local-hmac-v1:"):
        return False
    try:
        _, rest = token.split("local-hmac-v1:", 1)
        captured_iso, mac = rest.rsplit(":", 1)
    except ValueError:
        return False
    expected = hmac.new(config.audit_hmac_key(), f"ts|{sha256}|{captured_iso}".encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(mac, expected)


class TimestampAuthorityClient:
    """Client for RFC 3161 Timestamp Authorities with fail-safe fallback."""

    def __init__(self, tsa_url: Optional[str] = None):
        self.tsa_url = tsa_url or os.getenv("ARGON_TSA_URL", "").strip()

    def name(self) -> str:
        if self.tsa_url:
            return f"RFC_3161 (TSA: {self.tsa_url})"
        return "LOCAL_HMAC (RFC 3161 unconfigured)"

    async def request_timestamp_async(self, digest_hex: str) -> Tuple[str, str]:
        """Request a timestamp over the given hex digest asynchronously using httpx.AsyncClient.
        Returns (token_str, timestamp_type).
        """
        if not self.tsa_url:
            now_iso = datetime.now(timezone.utc).isoformat()
            return make_local_hmac_token(digest_hex, now_iso), "LOCAL_HMAC"

        try:
            req = tsp.TimeStampReq({
                "version": 1,
                "message_imprint": tsp.MessageImprint({
                    "hash_algorithm": algos.DigestAlgorithm({"algorithm": "sha256"}),
                    "hashed_message": bytes.fromhex(digest_hex),
                }),
                "cert_req": True,
                "nonce": secrets.randbits(64),
            })
            body = req.dump()
            headers = {"Content-Type": "application/timestamp-query"}
            async with httpx.AsyncClient(timeout=5.0) as client:
                res = await client.post(self.tsa_url, content=body, headers=headers)
                res.raise_for_status()

            resp = tsp.TimeStampResp.load(res.content)
            status = resp["status"]["status"].native
            if status not in (0, 1, "granted", "granted_with_mods"):
                try:
                    fail_info = resp["status"]["status_string"].native
                except Exception:
                    fail_info = None
                raise RuntimeError(f"TSA rejected timestamp request: status {status} ({fail_info})")

            der_token = resp["time_stamp_token"].dump()
            b64_token = base64.b64encode(der_token).decode("ascii")
            return b64_token, "RFC_3161"
        except Exception as exc:
            log.warning("RFC 3161 request to %s failed (%s); falling back to LOCAL_HMAC", self.tsa_url, exc)
            now_iso = datetime.now(timezone.utc).isoformat()
            return make_local_hmac_token(digest_hex, now_iso), "LOCAL_HMAC"

    def request_timestamp(self, digest_hex: str) -> Tuple[str, str]:
        """Request a timestamp over the given hex digest (synchronous entry point).
        Returns (token_str, timestamp_type).
        """
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop and loop.is_running():
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                return pool.submit(lambda: asyncio.run(self.request_timestamp_async(digest_hex))).result()
        else:
            return asyncio.run(self.request_timestamp_async(digest_hex))

    def verify_timestamp_detailed(self, digest_hex: str, token: Optional[str], timestamp_type: Optional[str] = None) -> Tuple[bool, str]:
        """Verify the integrity of a timestamp token against a SHA-256 digest.

        Returns:
            (is_valid: bool, verification_status: str)
            - (True, "LOCAL_HMAC_VERIFIED"): for verified LOCAL_HMAC tokens.
            - (False, "IMPRINT_ONLY_UNVERIFIED_SIGNATURE"): for RFC 3161 tokens where the message
              imprint matches the payload SHA-256 digest, but CMS signature and certificate chain
              against a configured TSA CA bundle have not yet been cryptographically verified.
            - (False, "INVALID"): if the digest does not match, the token is invalid/corrupt, or type mismatches.
        """
        if not token:
            return False, "INVALID"

        is_local_hmac = token.startswith("local-hmac-v1:") or token.startswith("hmac:")
        if timestamp_type == "LOCAL_HMAC" or (timestamp_type != "RFC_3161" and is_local_hmac):
            if verify_local_hmac_token(digest_hex, token):
                return True, "LOCAL_HMAC_VERIFIED"
            return False, "INVALID"

        if is_local_hmac:
            # Token is local HMAC, cannot be verified as RFC 3161
            return False, "INVALID"

        try:
            der_bytes = base64.b64decode(token.encode("ascii"))
            # Token may be ContentInfo or TSTInfo directly
            try:
                content_info = cms.ContentInfo.load(der_bytes)
                if content_info["content_type"].native == "signed_data":
                    signed_data = content_info["content"]
                    encap = signed_data["encap_content_info"]["content"]
                    if hasattr(encap, "parsed") and isinstance(encap.parsed, tsp.TSTInfo):
                        tst_info = encap.parsed
                    elif isinstance(encap.native, bytes):
                        tst_info = tsp.TSTInfo.load(encap.native)
                    else:
                        tst_info = tsp.TSTInfo.load(encap.dump())
                else:
                    return False, "INVALID"
            except Exception:
                # Try loading as direct TSTInfo
                tst_info = tsp.TSTInfo.load(der_bytes)

            hashed_msg = tst_info["message_imprint"]["hashed_message"].native
            expected_bytes = bytes.fromhex(digest_hex)
            if hmac.compare_digest(hashed_msg, expected_bytes):
                return False, "IMPRINT_ONLY_UNVERIFIED_SIGNATURE"
            return False, "INVALID"
        except Exception as exc:
            log.debug("RFC 3161 token validation failed: %s", exc)
            return False, "INVALID"

    def verify_timestamp(self, digest_hex: str, token: Optional[str], timestamp_type: Optional[str] = None) -> bool:
        """Verify the integrity of a timestamp token against a SHA-256 digest.

        Returns strictly a boolean: True for cryptographically verified tokens (LOCAL_HMAC),
        False for invalid tokens and for RFC 3161 tokens whose CMS signature is unverified.
        """
        is_valid, _ = self.verify_timestamp_detailed(digest_hex, token, timestamp_type)
        return is_valid


_DEFAULT_TSA_CLIENT: Optional[TimestampAuthorityClient] = None


def get_tsa_client() -> TimestampAuthorityClient:
    global _DEFAULT_TSA_CLIENT
    if _DEFAULT_TSA_CLIENT is None:
        _DEFAULT_TSA_CLIENT = TimestampAuthorityClient()
    return _DEFAULT_TSA_CLIENT


async def create_timestamp_token_async(sha256: str) -> Tuple[str, str]:
    """Helper to request a timestamp token asynchronously from the default TSA client."""
    return await get_tsa_client().request_timestamp_async(sha256)


def create_timestamp_token(sha256: str) -> Tuple[str, str]:
    """Helper to request a timestamp token from the default TSA client."""
    return get_tsa_client().request_timestamp(sha256)


def verify_timestamp_token_detailed(sha256: str, token: Optional[str], timestamp_type: Optional[str] = None) -> Tuple[bool, str]:
    """Helper to verify a timestamp token using the default TSA client, returning (is_valid, verification_status)."""
    if timestamp_type is None:
        if token and (token.startswith("local-hmac-v1:") or token.startswith("hmac:")):
            timestamp_type = "LOCAL_HMAC"
        else:
            timestamp_type = "RFC_3161"
    return get_tsa_client().verify_timestamp_detailed(sha256, token, timestamp_type)


def verify_timestamp_token(sha256: str, token: Optional[str], timestamp_type: Optional[str] = None) -> bool:
    """Helper to verify a timestamp token using the default TSA client, returning strictly boolean."""
    is_valid, _ = verify_timestamp_token_detailed(sha256, token, timestamp_type)
    return is_valid
