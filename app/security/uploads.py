"""Secure image validation, EXIF stripping, resizing, and safe re-encoding."""

from io import BytesIO

from fastapi import HTTPException, UploadFile, status
from PIL import Image, ImageOps, UnidentifiedImageError

from app.config import get_settings

ALLOWED_PIL_FORMATS = {"JPEG": "image/jpeg", "PNG": "image/png", "WEBP": "image/webp"}
MAX_PROCESSED_SIDE = 1024


async def validate_and_sanitize_image(upload: UploadFile | None) -> tuple[bytes, str] | None:
    """Validate uploaded image bytes, strip EXIF, resize safely, and re-encode."""
    if upload is None or not upload.filename:
        return None

    settings = get_settings()
    raw = await upload.read()
    if not raw:
        return None
    if len(raw) > settings.max_upload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Image exceeds the 4 MB upload limit.",
        )

    try:
        with Image.open(BytesIO(raw)) as probe:
            probe.verify()
        with Image.open(BytesIO(raw)) as img:
            fmt = (img.format or "").upper()
            if fmt not in ALLOWED_PIL_FORMATS:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Unsupported image format. Use JPEG, PNG, or WebP.",
                )
            width, height = img.size
            if width <= 0 or height <= 0 or width > settings.max_image_dimension or height > settings.max_image_dimension:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Image dimensions are outside safe limits.",
                )
            # Normalize orientation then re-encode without EXIF metadata
            img = ImageOps.exif_transpose(img)
            img.thumbnail((MAX_PROCESSED_SIDE, MAX_PROCESSED_SIDE))
            if fmt == "JPEG" and img.mode not in ("RGB", "L"):
                img = img.convert("RGB")
            elif fmt in ("PNG", "WEBP") and img.mode not in ("RGB", "RGBA"):
                img = img.convert("RGBA")

            out = BytesIO()
            save_kwargs = {"quality": 85} if fmt in ("JPEG", "WEBP") else {"optimize": True}
            img.save(out, format=fmt, **save_kwargs)
            return out.getvalue(), ALLOWED_PIL_FORMATS[fmt]
    except HTTPException:
        raise
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or corrupted image file.",
        ) from exc
