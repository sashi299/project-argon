import hashlib
import io
import re
from typing import Optional, Tuple, Dict, Any
from PIL import Image, ImageOps

MAX_IMAGE_DIMENSION = 2048
Image.MAX_IMAGE_PIXELS = 25_000_000      # decompression-bomb guard (raises DecompressionBombError -> rejected)
MAX_INPUT_BYTES = 10 * 1024 * 1024
ALLOWED_IMAGE_FORMATS = {"PNG", "JPEG", "WEBP", "BMP", "GIF"}

class MediaCDRProcessor:
    """
    Project ARGON Content Disarm & Reconstruction (CDR) Engine for Media
    Compliant with Master TRD v3.0 Section 12.3.
    """

    @staticmethod
    def disarm_image(image_bytes: bytes, output_format: str = "WEBP") -> Dict[str, Any]:
        """
        Disarms untrusted images by:
        1. Decoding inside memory-safe Pillow sandbox
        2. Stripping EXIF metadata, ICC profiles, and arbitrary chunks
        3. Normalizing orientation
        4. Clamping maximum dimensions (resampling)
        5. Re-encoding to a clean, canonical format (WebP/PNG)

        LIMITATION: re-encoding removes metadata/chunks and malformed-container tricks, but pixel-domain steganography
        (e.g. LSB payloads) can survive. This reduces risk; it does not prove the image is payload-free.
        """
        raw_hash = hashlib.sha256(image_bytes).hexdigest()
        if len(image_bytes) > MAX_INPUT_BYTES:
            return {"status": "BLOCKED_TOO_LARGE", "raw_sha256": raw_hash, "disarmed_bytes": None, "disarmed_sha256": None,
                    "details": f"Input exceeds {MAX_INPUT_BYTES} bytes"}
        try:
            with Image.open(io.BytesIO(image_bytes)) as img:
                orig_format = img.format
                orig_size = img.size

                if orig_format not in ALLOWED_IMAGE_FORMATS:
                    return {
                        "status": "BLOCKED_UNSUPPORTED_FORMAT",
                        "raw_sha256": raw_hash,
                        "orig_format": orig_format,
                        "disarmed_bytes": None,
                        "disarmed_sha256": None,
                        "details": f"Format {orig_format} is disallowed for analyst protection."
                    }

                # Normalize orientation and strip EXIF
                try:
                    img = ImageOps.exif_transpose(img)
                except (ValueError, SyntaxError, TypeError, OSError):
                    pass

                # Clamping dimension
                w, h = img.size
                if w > MAX_IMAGE_DIMENSION or h > MAX_IMAGE_DIMENSION:
                    img.thumbnail((MAX_IMAGE_DIMENSION, MAX_IMAGE_DIMENSION), Image.Resampling.LANCZOS)

                # Recreate raw RGB or RGBA pixel buffer to drop any hidden chunks/steganography headers
                if img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info):
                    clean_img = Image.new("RGBA", img.size)
                    clean_img.paste(img, (0, 0))
                else:
                    clean_img = Image.new("RGB", img.size)
                    clean_img.paste(img.convert("RGB"), (0, 0))

                out_buf = io.BytesIO()
                clean_format = "WEBP" if output_format.upper() == "WEBP" else "PNG"
                clean_img.save(out_buf, format=clean_format, quality=85, method=6)
                disarmed_bytes = out_buf.getvalue()
                disarmed_hash = hashlib.sha256(disarmed_bytes).hexdigest()

                return {
                    "status": "DISARMED_OK",
                    "raw_sha256": raw_hash,
                    "disarmed_sha256": disarmed_hash,
                    "original_format": orig_format,
                    "clean_format": clean_format,
                    "original_size": orig_size,
                    "clean_size": clean_img.size,
                    "byte_count": len(disarmed_bytes),
                    "disarmed_bytes": disarmed_bytes,
                }
        except Exception as exc:
            return {
                "status": "CORRUPTED_OR_MALICIOUS_REJECTED",
                "raw_sha256": raw_hash,
                "error": str(exc),
                "disarmed_bytes": None,
                "disarmed_sha256": None,
            }

    @staticmethod
    def inspect_and_filter_binary(data: bytes, filename: Optional[str] = None) -> Dict[str, Any]:
        """
        FR-06 / TRD Section 12.3:
        Archives & executables: Block; record hash and type only. No executable content delivered to client.
        """
        sha256_hash = hashlib.sha256(data).hexdigest()
        byte_len = len(data)
        magic_header = data[:8]

        is_executable = False
        detected_type = "UNKNOWN"

        if magic_header.startswith(b"MZ"):
            is_executable = True
            detected_type = "WINDOWS_PE_EXECUTABLE"
        elif magic_header.startswith(b"\x7fELF"):
            is_executable = True
            detected_type = "LINUX_ELF_BINARY"
        elif magic_header.startswith(b"\xca\xfe\xba\xbe") or magic_header.startswith(b"\xcf\xfa\xed\xfe"):
            is_executable = True
            detected_type = "MACHO_BINARY"
        elif magic_header.startswith(b"PK\x03\x04"):
            detected_type = "ZIP_OR_OFFICE_ARCHIVE"
        elif magic_header.startswith(b"%PDF"):
            detected_type = "PDF_DOCUMENT"
        elif magic_header.startswith(b"Rar!\x1a\x07"):
            detected_type = "RAR_ARCHIVE"
        elif magic_header.startswith(b"\x1f\x8b"):
            detected_type = "GZIP_ARCHIVE"

        # Check for PDF active scripts
        suspicious_tags = []
        if detected_type == "PDF_DOCUMENT":
            text_preview = data[:32768].decode("latin-1", errors="ignore")
            for pattern in ["/JavaScript", "/JS", "/Launch", "/SubmitForm", "/ImportData", "/RichMedia"]:
                if pattern in text_preview:
                    suspicious_tags.append(pattern)

        return {
            "status": "BLOCKED" if is_executable or len(suspicious_tags) > 0 else "METADATA_RECORDED",
            "is_executable": is_executable,
            "detected_type": detected_type,
            "sha256": sha256_hash,
            "byte_size": byte_len,
            "filename": filename,
            "suspicious_tags": suspicious_tags,
            "action": "QUARANTINED" if is_executable else "PASSTHROUGH_METADATA_ONLY",
        }
