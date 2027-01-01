from __future__ import annotations

import os
import re
import secrets
from urllib.parse import quote
from supabase import Client

MAX_ROOM_PHOTO_BYTES = 5 * 1024 * 1024
MAX_ROOM_PHOTOS_PER_REQUEST = 6
ALLOWED_PHOTO_EXTS = {".jpg", ".jpeg", ".png", ".webp"}


def normalize_wa(phone: str | None, fallback: str) -> str:
    digits = re.sub(r"\D", "", phone or "")
    if not digits:
        return fallback
    if digits.startswith("0"):
        return "62" + digits[1:]
    return digits


def build_wa_link(phone: str | None, text: str, fallback: str) -> str:
    target = normalize_wa(phone, fallback)
    return f"https://wa.me/{target}?text={quote(text)}"


def generate_readable_password() -> str:
    return f"kost-{secrets.token_hex(3)}"


def fetch_owner_phone(db: Client, fallback: str) -> str:
    try:
        rows = db.table("owners").select("phone").limit(1).execute().data or []
        if rows and rows[0].get("phone"):
            return normalize_wa(rows[0]["phone"], fallback)
    except Exception:
        pass
    return fallback


def fetch_kost_profile(db: Client) -> dict:
    profile = {
        "name": (os.getenv("KOST_NAME") or "Kost Kita").strip(),
        "address": (os.getenv("KOST_ADDRESS") or "Yogyakarta").strip(),
        "tagline": (
            os.getenv("KOST_TAGLINE")
            or "Hunian nyaman, aman, dengan ketersediaan kamar & fasilitas ter-update."
        ).strip(),
        "facilities": [
            f.strip()
            for f in (
                os.getenv("KOST_FACILITIES")
                or "Wi-Fi Cepat,Parkir Motor,CCTV 24 Jam,Air Bersih,Ruang Jemur"
            ).split(",")
            if f.strip()
        ],
    }
    try:
        rows = db.table("kost_settings").select("*").limit(1).execute().data or []
        if rows:
            row = rows[0]
            profile["name"] = row.get("name") or profile["name"]
            profile["address"] = row.get("address") or profile["address"]
            profile["tagline"] = row.get("tagline") or profile["tagline"]
            if isinstance(row.get("facilities"), list) and row["facilities"]:
                profile["facilities"] = [str(x) for x in row["facilities"] if str(x).strip()]
    except Exception:
        pass
    return profile


def sync_room_status_from_tenancies(db: Client, room_id: str | None) -> str:
    if not room_id:
        return "available"
    active_rows = (
        db.table("tenancies")
        .select("id")
        .eq("room_id", room_id)
        .eq("status", "active")
        .execute()
        .data
        or []
    )
    room_rows = db.table("rooms").select("status").eq("id", room_id).limit(1).execute().data or []
    current_status = room_rows[0].get("status") if room_rows else "available"
    if active_rows:
        target = "occupied"
    elif current_status == "maintenance":
        target = "maintenance"
    else:
        target = "available"
    db.table("rooms").update({"status": target}).eq("id", room_id).execute()
    return target


def delete_auth_user_safe(
    db: Client, auth_user_id: str | None, email: str | None = None
) -> tuple[bool, str | None]:
    uid = auth_user_id
    if not uid and email:
        try:
            users_res = db.auth.admin.list_users()
            users_list = (
                getattr(users_res, "users", None)
                or (users_res if isinstance(users_res, list) else [])
            )
            for u in users_list:
                if (getattr(u, "email", "") or "").lower() == email.strip().lower():
                    uid = getattr(u, "id", None)
                    break
        except Exception:
            pass
    if not uid:
        return False, None
    try:
        db.auth.admin.delete_user(uid)
        return True, None
    except Exception as exc:
        return False, f"Akun Auth gagal dihapus otomatis: {exc}"


def upload_room_photo(
    db: Client,
    bucket: str,
    room_key: str,
    file_storage,
    max_bytes: int = MAX_ROOM_PHOTO_BYTES,
) -> str | None:
    if not file_storage or not file_storage.filename:
        return None
    ext = os.path.splitext(file_storage.filename)[1].lower()
    if ext not in ALLOWED_PHOTO_EXTS:
        raise ValueError("Format foto harus JPG, JPEG, PNG, atau WEBP.")

    content = file_storage.read()
    if not content:
        raise ValueError("File foto kosong.")
    if len(content) > max_bytes:
        raise ValueError("Ukuran foto maksimal 5 MB. Kompres dulu sebelum diunggah.")

    path = f"rooms/{room_key}-{secrets.token_hex(4)}{ext}"
    db.storage.from_(bucket).upload(
        path,
        content,
        {"content-type": file_storage.mimetype or "image/jpeg", "upsert": "true"},
    )
    public = db.storage.from_(bucket).get_public_url(path)
    if isinstance(public, dict):
        url = public.get("publicUrl") or public.get("public_url")
    else:
        url = getattr(public, "public_url", None) or getattr(public, "publicUrl", None) or str(public or "")
    return url.strip() or None


def _extract_storage_path(public_url: str | None, bucket: str) -> str | None:
    if not public_url:
        return None
    marker = f"/object/public/{bucket}/"
    if marker in public_url:
        return public_url.split(marker, 1)[1].split("?", 1)[0]
    return None


def delete_room_photo_safe(db: Client, bucket: str, photo_url: str | None) -> None:
    path = _extract_storage_path(photo_url, bucket)
    if not path:
        return
    try:
        db.storage.from_(bucket).remove([path])
    except Exception:
        pass


def fetch_room_photos_map(db: Client, room_ids: list[str]) -> dict[str, list[dict]]:
    if not room_ids:
        return {}
    try:
        rows = (
            db.table("room_photos")
            .select("id, room_id, photo_url, caption, sort_order, created_at")
            .in_("room_id", room_ids)
            .order("sort_order")
            .order("created_at")
            .execute()
            .data
            or []
        )
    except Exception:
        return {rid: [] for rid in room_ids}

    grouped: dict[str, list[dict]] = {rid: [] for rid in room_ids}
    for row in rows:
        rid = row.get("room_id")
        if rid in grouped:
            grouped[rid].append(row)
    return grouped


def sync_room_cover_photo(db: Client, room_id: str) -> str | None:
    try:
        rows = (
            db.table("room_photos")
            .select("photo_url")
            .eq("room_id", room_id)
            .order("sort_order")
            .order("created_at")
            .limit(1)
            .execute()
            .data
            or []
        )
        cover_url = rows[0].get("photo_url") if rows else None
        db.table("rooms").update({"photo_url": cover_url}).eq("id", room_id).execute()
        return cover_url
    except Exception:
        return None