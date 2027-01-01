import os
import re
import secrets
import sys
from datetime import date, timedelta
from functools import wraps
from pathlib import Path

ROOT_DIR = str(Path(__file__).resolve().parent)
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from dotenv import load_dotenv
from flask import (
    Flask,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_wtf.csrf import CSRFProtect
from supabase import Client, create_client

from services.kost_service import (
    MAX_ROOM_PHOTOS_PER_REQUEST,
    build_wa_link,
    delete_auth_user_safe,
    delete_room_photo_safe,
    fetch_kost_profile,
    fetch_owner_phone,
    fetch_room_photos_map,
    generate_readable_password,
    sync_room_cover_photo,
    sync_room_status_from_tenancies,
    upload_room_photo,
)

load_dotenv()


def _create_app() -> Flask:
    app = Flask(__name__, template_folder="templates")

    secret_key = os.getenv("FLASK_SECRET_KEY") or os.getenv("SECRET_KEY") or secrets.token_hex(32)
    app.config["SECRET_KEY"] = secret_key
    app.config["WTF_CSRF_TIME_LIMIT"] = 3600
    app.config["MAX_CONTENT_LENGTH"] = 32 * 1024 * 1024
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    if os.getenv("FLASK_ENV") == "production" or os.getenv("VERCEL") == "1":
        app.config["SESSION_COOKIE_SECURE"] = True

    csrf = CSRFProtect()
    csrf.init_app(app)

    supabase_url = (os.getenv("SUPABASE_URL") or "").strip()
    supabase_anon_key = (os.getenv("SUPABASE_ANON_KEY") or "").strip()
    supabase_service_key = (os.getenv("SUPABASE_SERVICE_ROLE_KEY") or supabase_anon_key).strip()
    payment_bucket = (os.getenv("SUPABASE_PAYMENT_BUCKET") or "payment-proofs").strip()
    room_photo_bucket = (os.getenv("SUPABASE_ROOM_BUCKET") or "rooms").strip()
    owner_wa_default = re.sub(r"\D", "", os.getenv("OWNER_WA_NUMBER") or "6281234567890")

    def get_admin_client() -> Client:
        if not supabase_url or not supabase_service_key:
            raise RuntimeError("SUPABASE_URL atau SUPABASE_SERVICE_ROLE_KEY belum diatur.")
        return create_client(supabase_url, supabase_service_key)

    def get_auth_client() -> Client:
        if not supabase_url or not supabase_anon_key:
            raise RuntimeError("SUPABASE_URL atau SUPABASE_ANON_KEY belum diatur.")
        return create_client(supabase_url, supabase_anon_key)

    def current_user() -> dict | None:
        user = session.get("user")
        if not isinstance(user, dict) or not user.get("role"):
            return None
        return user

    def role_required(expected_role: str):
        def decorator(fn):
            @wraps(fn)
            def wrapper(*args, **kwargs):
                user = current_user()
                if not user:
                    login_ep = "login_tenant" if expected_role == "tenant" else "login_owner"
                    flash("Silakan login terlebih dahulu.", "error")
                    return redirect(url_for(login_ep))
                if user.get("role") != expected_role:
                    flash("Akses tidak diizinkan untuk peran ini.", "error")
                    return redirect(
                        url_for("tenant_dashboard" if user.get("role") == "tenant" else "owner_dashboard")
                    )
                return fn(*args, **kwargs)

            return wrapper

        return decorator

    @app.context_processor
    def inject_nav_counts():
        user = current_user()
        if not user or user.get("role") != "owner":
            return {"open_complaints_count": 0, "due_count": 0}
        try:
            db = get_admin_client()
            complaints = db.table("complaints").select("id").eq("status", "open").execute().data or []
            invoices = (
                db.table("invoices")
                .select("id")
                .in_("status", ["unpaid", "pending", "overdue"])
                .execute()
                .data
                or []
            )
            return {"open_complaints_count": len(complaints), "due_count": len(invoices)}
        except Exception:
            return {"open_complaints_count": 0, "due_count": 0}

    def attach_room_photos(db: Client, rooms: list[dict]) -> list[dict]:
        room_ids = [r["id"] for r in rooms if r.get("id")]
        photos_map = fetch_room_photos_map(db, room_ids)
        for r in rooms:
            rid = r.get("id")
            items = photos_map.get(rid, [])
            if not items and r.get("photo_url"):
                items = [{"id": None, "room_id": rid, "photo_url": r["photo_url"], "caption": None}]
            r["photos"] = items
            if not r.get("photo_url") and items:
                r["photo_url"] = items[0].get("photo_url")
        return rooms

    def hydrate_tenancies(db: Client, tenancies: list[dict]) -> list[dict]:
        tenant_ids = [t["tenant_id"] for t in tenancies if t.get("tenant_id")]
        room_ids = [t["room_id"] for t in tenancies if t.get("room_id")]

        tenants_map = {}
        if tenant_ids:
            t_rows = (
                db.table("tenants")
                .select("id, auth_user_id, full_name, email, phone, status, initial_password")
                .in_("id", tenant_ids)
                .execute()
                .data
                or []
            )
            tenants_map = {r["id"]: r for r in t_rows}

        rooms_map = {}
        if room_ids:
            r_rows = (
                db.table("rooms")
                .select("id, name, category, price, status, notes, photo_url")
                .in_("id", room_ids)
                .execute()
                .data
                or []
            )
            rooms_map = {r["id"]: r for r in r_rows}

        hydrated = []
        for t in tenancies:
            item = dict(t)
            item["tenants"] = tenants_map.get(t.get("tenant_id")) or {}
            item["rooms"] = rooms_map.get(t.get("room_id")) or {}
            hydrated.append(item)
        return hydrated

    def upsert_auth_user_and_password(
        db: Client,
        email: str,
        password: str,
        full_name: str,
        existing_auth_id: str | None = None,
    ):
        if existing_auth_id:
            db.auth.admin.update_user_by_id(
                existing_auth_id,
                {
                    "password": password,
                    "email_confirm": True,
                    "user_metadata": {"full_name": full_name, "role": "tenant"},
                },
            )
            return existing_auth_id

        try:
            created = db.auth.admin.create_user(
                {
                    "email": email,
                    "password": password,
                    "email_confirm": True,
                    "user_metadata": {"full_name": full_name, "role": "tenant"},
                }
            )
            user_obj = getattr(created, "user", None)
            if user_obj and getattr(user_obj, "id", None):
                return user_obj.id
        except Exception:
            users_res = db.auth.admin.list_users()
            users_list = (
                getattr(users_res, "users", None)
                or (users_res if isinstance(users_res, list) else [])
            )
            for u in users_list:
                if (getattr(u, "email", "") or "").lower() == email.lower():
                    uid = getattr(u, "id", None)
                    if uid:
                        db.auth.admin.update_user_by_id(
                            uid,
                            {
                                "password": password,
                                "email_confirm": True,
                                "user_metadata": {"full_name": full_name, "role": "tenant"},
                            },
                        )
                        return uid
            raise
        return None

    # ---------------- PUBLIC LANDING ----------------

    @app.route("/")
    def index():
        db = get_admin_client()
        profile = fetch_kost_profile(db)
        owner_wa = fetch_owner_phone(db, owner_wa_default)
        rooms = attach_room_photos(db, db.table("rooms").select("*").order("name").execute().data or [])
        active_tenancies = (
            db.table("tenancies").select("room_id").eq("status", "active").execute().data or []
        )
        occupied_ids = {t.get("room_id") for t in active_tenancies if t.get("room_id")}

        available_count = 0
        gallery = []
        for r in rooms:
            is_occupied = (r.get("id") in occupied_ids) or (r.get("status") == "occupied")
            is_available = (not is_occupied) and (r.get("status") == "available")
            r["is_available"] = is_available
            if is_available:
                available_count += 1
            msg = (
                f"Halo Pemilik {profile['name']}, saya berminat menyewa kamar {r.get('name')} "
                f"({r.get('category')}, Rp {float(r.get('price') or 0):,.0f}/bln)."
            )
            r["wa_booking_link"] = build_wa_link(owner_wa, msg, owner_wa_default)
            for p in r.get("photos") or []:
                if p.get("photo_url"):
                    gallery.append({"name": r.get("name"), "url": p["photo_url"], "notes": r.get("notes")})

        return render_template(
            "landing.html",
            profile=profile,
            rooms=rooms,
            gallery=gallery,
            available_count=available_count,
            occupied_count=len(rooms) - available_count,
        )

    # ---------------- AUTH ----------------

    def _handle_login(expected_role: str):
        owner_wa_link = None
        if expected_role == "tenant":
            try:
                db = get_admin_client()
                owner_phone = fetch_owner_phone(db, owner_wa_default)
                owner_wa_link = build_wa_link(
                    owner_phone,
                    "Halo Pemilik Kost, saya penghuni lupa password akun saya. Boleh dibantu cek/reset passwordnya?",
                    owner_wa_default,
                )
            except Exception:
                owner_wa_link = build_wa_link(
                    owner_wa_default,
                    "Halo Pemilik Kost, saya lupa password akun saya.",
                    owner_wa_default,
                )

        if request.method == "POST":
            email = (request.form.get("email") or "").strip().lower()
            password = (request.form.get("password") or "").strip()

            if not email or not password:
                flash("Email dan password wajib diisi.", "error")
                return render_template(
                    "login.html",
                    login_role=expected_role,
                    owner_wa_link=owner_wa_link,
                    title="Login Pemilik Kost" if expected_role == "owner" else "Login Penghuni Kost",
                )

            try:
                auth_client = get_auth_client()
                auth_res = auth_client.auth.sign_in_with_password({"email": email, "password": password})
                auth_user = getattr(auth_res, "user", None)
                if not auth_user:
                    flash("Email atau password salah.", "error")
                    return redirect(url_for("login_tenant" if expected_role == "tenant" else "login_owner"))

                db = get_admin_client()
                if expected_role == "owner":
                    owner_rows = (
                        db.table("owners")
                        .select("id, email, full_name")
                        .eq("id", auth_user.id)
                        .limit(1)
                        .execute()
                        .data
                        or []
                    )
                    if not owner_rows:
                        flash("Akun ini bukan pemilik kost.", "error")
                        return redirect(url_for("login_owner"))
                    owner = owner_rows[0]
                    session.clear()
                    session["user"] = {
                        "id": owner["id"],
                        "role": "owner",
                        "name": owner.get("full_name") or email,
                        "email": owner.get("email") or email,
                    }
                    return redirect(url_for("owner_dashboard"))

                tenant_rows = (
                    db.table("tenants")
                    .select("id, auth_user_id, email, full_name, status")
                    .eq("auth_user_id", auth_user.id)
                    .eq("status", "active")
                    .limit(1)
                    .execute()
                    .data
                    or []
                )
                if not tenant_rows:
                    flash("Akun penghuni sudah tidak aktif atau belum terhubung. Hubungi pemilik kost.", "error")
                    return redirect(url_for("login_tenant"))

                tenant = tenant_rows[0]
                session.clear()
                session["user"] = {
                    "id": auth_user.id,
                    "tenant_id": tenant["id"],
                    "role": "tenant",
                    "name": tenant.get("full_name") or email,
                    "email": tenant.get("email") or email,
                }
                return redirect(url_for("tenant_dashboard"))
            except Exception:
                flash(
                    "Email atau password salah. Jika lupa password, hubungi pemilik kost via WhatsApp di bawah.",
                    "error",
                )

        return render_template(
            "login.html",
            login_role=expected_role,
            owner_wa_link=owner_wa_link,
            title="Login Pemilik Kost" if expected_role == "owner" else "Login Penghuni Kost",
        )

    @app.route("/login/owner", methods=["GET", "POST"])
    def login_owner():
        return _handle_login("owner")

    @app.route("/login/tenant", methods=["GET", "POST"])
    def login_tenant():
        return _handle_login("tenant")

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        flash("Kamu sudah keluar.", "success")
        return redirect(url_for("index"))

    # ---------------- OWNER ROUTES ----------------

    @app.route("/owner/dashboard")
    @role_required("owner")
    def owner_dashboard():
        db = get_admin_client()
        profile = fetch_kost_profile(db)
        owner_wa = fetch_owner_phone(db, owner_wa_default)
        rooms = attach_room_photos(db, db.table("rooms").select("*").order("name").execute().data or [])
        active_tenancies = hydrate_tenancies(
            db, db.table("tenancies").select("*").eq("status", "active").execute().data or []
        )
        active_by_room = {t["room_id"]: t for t in active_tenancies if t.get("room_id")}
        occupied_count = 0
        available_count = 0
        gallery = []

        for r in rooms:
            t = active_by_room.get(r["id"])
            r["is_occupied_live"] = bool(t)
            r["tenant_name"] = (t.get("tenants") or {}).get("full_name") if t else None
            is_occupied = r["is_occupied_live"] or r.get("status") == "occupied"
            is_available = (not is_occupied) and (r.get("status") == "available")
            r["is_available"] = is_available
            if is_occupied:
                occupied_count += 1
            elif is_available:
                available_count += 1
            else:
                occupied_count += 1

            msg = (
                f"Halo Pemilik {profile['name']}, saya berminat menyewa kamar {r.get('name')} "
                f"({r.get('category')}, Rp {float(r.get('price') or 0):,.0f}/bln)."
            )
            r["wa_booking_link"] = build_wa_link(owner_wa, msg, owner_wa_default)
            for p in r.get("photos") or []:
                if p.get("photo_url"):
                    gallery.append({"name": r.get("name"), "url": p["photo_url"], "notes": r.get("notes")})

        paid_invoices = db.table("invoices").select("amount, paid_amount, status").execute().data or []
        expenses = db.table("expenses").select("amount").execute().data or []
        total_income = sum(
            float(i.get("amount") or 0) if i.get("status") == "paid" else float(i.get("paid_amount") or 0)
            for i in paid_invoices
        )
        total_expenses = sum(float(e.get("amount") or 0) for e in expenses)

        return render_template(
            "dashboard.html",
            profile=profile,
            rooms=rooms,
            gallery=gallery,
            occupied_count=occupied_count,
            available_count=available_count,
            total_income=total_income,
            total_expenses=total_expenses,
            net_profit=total_income - total_expenses,
        )

    @app.route("/owner/rooms", methods=["GET", "POST"])
    @role_required("owner")
    def owner_rooms():
        db = get_admin_client()
        if request.method == "POST":
            action = (request.form.get("action") or "").strip()

            if action == "remove_photo":
                room_id = (request.form.get("room_id") or "").strip()
                photo_id = (request.form.get("photo_id") or "").strip()
                photo_url_form = (request.form.get("photo_url") or "").strip()
                if not room_id:
                    flash("ID kamar tidak ditemukan.", "error")
                    return redirect(url_for("owner_rooms"))
                try:
                    target_url = photo_url_form
                    if photo_id:
                        p_rows = (
                            db.table("room_photos")
                            .select("photo_url")
                            .eq("id", photo_id)
                            .eq("room_id", room_id)
                            .limit(1)
                            .execute()
                            .data
                            or []
                        )
                        if p_rows:
                            target_url = p_rows[0].get("photo_url") or target_url
                        db.table("room_photos").delete().eq("id", photo_id).eq("room_id", room_id).execute()
                    elif target_url:
                        db.table("room_photos").delete().eq("room_id", room_id).eq("photo_url", target_url).execute()

                    delete_room_photo_safe(db, room_photo_bucket, target_url)

                    remaining = (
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
                    if remaining:
                        db.table("rooms").update({"photo_url": remaining[0].get("photo_url")}).eq("id", room_id).execute()
                    else:
                        r_rows = db.table("rooms").select("photo_url").eq("id", room_id).limit(1).execute().data or []
                        old_cover = r_rows[0].get("photo_url") if r_rows else None
                        if old_cover and old_cover == target_url:
                            db.table("rooms").update({"photo_url": None}).eq("id", room_id).execute()
                        elif not photo_id:
                            delete_room_photo_safe(db, room_photo_bucket, old_cover)
                            db.table("rooms").update({"photo_url": None}).eq("id", room_id).execute()

                    flash("Foto kamar dihapus.", "success")
                except Exception as exc:
                    flash(f"Gagal menghapus foto: {exc}", "error")
                return redirect(url_for("owner_rooms"))

            if action == "delete":
                room_id = (request.form.get("room_id") or "").strip()
                if not room_id:
                    flash("ID kamar tidak ditemukan.", "error")
                    return redirect(url_for("owner_rooms"))
                try:
                    active_tenancies = (
                        db.table("tenancies")
                        .select("id")
                        .eq("room_id", room_id)
                        .eq("status", "active")
                        .execute()
                        .data
                        or []
                    )
                    if active_tenancies:
                        flash(
                            "Kamar masih ditempati penghuni aktif. Checkout & hapus akun penghuni dulu sebelum menghapus kamar.",
                            "error",
                        )
                        return redirect(url_for("owner_rooms"))

                    urls_to_delete = set()
                    r_rows = db.table("rooms").select("photo_url").eq("id", room_id).limit(1).execute().data or []
                    if r_rows and r_rows[0].get("photo_url"):
                        urls_to_delete.add(r_rows[0]["photo_url"])
                    p_rows = db.table("room_photos").select("photo_url").eq("room_id", room_id).execute().data or []
                    for p in p_rows:
                        if p.get("photo_url"):
                            urls_to_delete.add(p["photo_url"])
                    for u in urls_to_delete:
                        delete_room_photo_safe(db, room_photo_bucket, u)

                    db.table("rooms").delete().eq("id", room_id).execute()
                    flash("Kamar berhasil dihapus.", "success")
                except Exception as exc:
                    flash(f"Gagal menghapus kamar: {exc}", "error")
                return redirect(url_for("owner_rooms"))

            name = (request.form.get("name") or "").strip()
            category = (request.form.get("category") or "biasa").strip()
            status = (request.form.get("status") or "available").strip()
            notes = (request.form.get("notes") or "").strip()
            if category not in ("biasa", "eksklusif"):
                category = "biasa"
            if status not in ("available", "occupied", "maintenance"):
                status = "available"
            try:
                price_raw = (request.form.get("price") or "0").replace(",", ".").strip()
                price = float(price_raw)
                if price < 0:
                    raise ValueError()
            except ValueError:
                flash("Harga kamar tidak valid.", "error")
                return redirect(url_for("owner_rooms"))

            photo_files = [f for f in request.files.getlist("photos") if f and f.filename]
            if not photo_files:
                single = request.files.get("photo")
                if single and single.filename:
                    photo_files = [single]

            if len(photo_files) > MAX_ROOM_PHOTOS_PER_REQUEST:
                flash(f"Maksimal {MAX_ROOM_PHOTOS_PER_REQUEST} foto per sekali unggah.", "error")
                return redirect(url_for("owner_rooms"))

            try:
                payload = {
                    "name": name,
                    "category": category,
                    "price": price,
                    "status": status,
                    "notes": notes or None,
                }
                if action == "create":
                    if not name:
                        flash("Nama kamar wajib diisi.", "error")
                        return redirect(url_for("owner_rooms"))

                    uploaded_urls = []
                    room_key = name.lower().replace(" ", "-")
                    for pf in photo_files:
                        url = upload_room_photo(db, room_photo_bucket, room_key, pf)
                        if url:
                            uploaded_urls.append(url)
                    if uploaded_urls:
                        payload["photo_url"] = uploaded_urls[0]

                    inserted = db.table("rooms").insert(payload).execute().data or []
                    if inserted and uploaded_urls:
                        new_room_id = inserted[0]["id"]
                        rows_to_insert = [
                            {"room_id": new_room_id, "photo_url": u, "sort_order": idx}
                            for idx, u in enumerate(uploaded_urls)
                        ]
                        db.table("room_photos").insert(rows_to_insert).execute()
                    flash("Kamar baru berhasil ditambahkan.", "success")

                elif action == "update":
                    room_id = (request.form.get("room_id") or "").strip()
                    if not room_id:
                        flash("ID kamar tidak ditemukan.", "error")
                        return redirect(url_for("owner_rooms"))

                    active_tenancies = (
                        db.table("tenancies")
                        .select("id, tenant_id")
                        .eq("room_id", room_id)
                        .eq("status", "active")
                        .execute()
                        .data
                        or []
                    )
                    if active_tenancies and status == "available":
                        flash(
                            "Kamar masih ditempati penghuni aktif. Checkout & hapus akun penghuni dulu sebelum mengubah status menjadi kosong.",
                            "error",
                        )
                        return redirect(url_for("owner_rooms"))

                    db.table("rooms").update(payload).eq("id", room_id).execute()

                    if photo_files:
                        existing_count = len(
                            db.table("room_photos").select("id").eq("room_id", room_id).execute().data or []
                        )
                        rows_to_insert = []
                        for idx, pf in enumerate(photo_files):
                            url = upload_room_photo(db, room_photo_bucket, str(room_id), pf)
                            if url:
                                rows_to_insert.append(
                                    {
                                        "room_id": room_id,
                                        "photo_url": url,
                                        "sort_order": existing_count + idx,
                                    }
                                )
                        if rows_to_insert:
                            db.table("room_photos").insert(rows_to_insert).execute()
                            sync_room_cover_photo(db, room_id)

                    sync_room_status_from_tenancies(db, room_id)
                    flash("Data & foto kamar berhasil diperbarui.", "success")
            except Exception as exc:
                flash(f"Gagal menyimpan kamar: {exc}", "error")
            return redirect(url_for("owner_rooms"))

        rooms = attach_room_photos(db, db.table("rooms").select("*").order("name").execute().data or [])
        active_tenancies = hydrate_tenancies(
            db, db.table("tenancies").select("*").eq("status", "active").execute().data or []
        )
        active_by_room = {t["room_id"]: t for t in active_tenancies if t.get("room_id")}
        for r in rooms:
            t = active_by_room.get(r["id"])
            r["has_active_tenant"] = bool(t)
            r["active_tenant_name"] = (t.get("tenants") or {}).get("full_name") if t else None
        return render_template("rooms.html", rooms=rooms)

    @app.route("/owner/checkin", methods=["GET", "POST"])
    @role_required("owner")
    def owner_checkin():
        db = get_admin_client()
        if request.method == "POST":
            full_name = (request.form.get("full_name") or "").strip()
            email = (request.form.get("email") or "").strip().lower()
            phone = (request.form.get("phone") or "").strip()
            raw_password = (request.form.get("password") or "").strip()
            room_id = request.form.get("room_id")
            due_or_end_date = (request.form.get("due_date") or request.form.get("end_date") or "").strip()
            if not due_or_end_date:
                due_or_end_date = (date.today() + timedelta(days=30)).isoformat()
            emergency_contact = (request.form.get("emergency_contact") or "").strip()
            payment_status = request.form.get("payment_status") or "unpaid"

            if not full_name or not email or not room_id:
                flash("Nama, email, dan kamar wajib diisi.", "error")
                return redirect(url_for("owner_checkin"))

            password = raw_password or generate_readable_password()
            if len(password) < 6:
                flash("Password minimal 6 karakter agar diterima sistem login.", "error")
                return redirect(url_for("owner_checkin"))

            try:
                room_rows = (
                    db.table("rooms").select("id, name, price").eq("id", room_id).limit(1).execute().data or []
                )
                if not room_rows:
                    flash("Kamar tidak ditemukan.", "error")
                    return redirect(url_for("owner_checkin"))
                room = room_rows[0]

                amount_raw = request.form.get("amount")
                amount = float(amount_raw) if amount_raw else float(room.get("price") or 0)
                deposit = float(request.form.get("deposit") or 0)

                existing_tenants = (
                    db.table("tenants").select("id, auth_user_id").eq("email", email).limit(1).execute().data or []
                )
                existing_auth_id = existing_tenants[0].get("auth_user_id") if existing_tenants else None
                auth_user_id = upsert_auth_user_and_password(db, email, password, full_name, existing_auth_id)

                if existing_tenants:
                    tenant_id = existing_tenants[0]["id"]
                    db.table("tenants").update(
                        {
                            "full_name": full_name,
                            "phone": phone or None,
                            "auth_user_id": auth_user_id,
                            "status": "active",
                            "initial_password": password,
                        }
                    ).eq("id", tenant_id).execute()
                else:
                    inserted_tenant = (
                        db.table("tenants")
                        .insert(
                            {
                                "auth_user_id": auth_user_id,
                                "email": email,
                                "full_name": full_name,
                                "phone": phone or None,
                                "status": "active",
                                "initial_password": password,
                            }
                        )
                        .execute()
                        .data
                    )
                    tenant_id = inserted_tenant[0]["id"]

                inserted_tenancy = (
                    db.table("tenancies")
                    .insert(
                        {
                            "room_id": room_id,
                            "tenant_id": tenant_id,
                            "duration_type": "monthly",
                            "deposit_amount": deposit,
                            "emergency_contact": emergency_contact or None,
                            "end_date": due_or_end_date,
                            "status": "active",
                        }
                    )
                    .execute()
                    .data
                )
                tenancy_id = inserted_tenancy[0]["id"]

                db.table("invoices").insert(
                    {
                        "tenancy_id": tenancy_id,
                        "amount": amount,
                        "due_date": due_or_end_date,
                        "status": "paid" if payment_status == "paid" else "unpaid",
                    }
                ).execute()

                db.table("rooms").update({"status": "occupied"}).eq("id", room_id).execute()

                flash(
                    f"Check-in {full_name} ({room['name']}) berhasil. Email: {email} | Password: {password}",
                    "success",
                )
                return redirect(url_for("owner_tenants"))
            except Exception as exc:
                flash(f"Gagal proses check-in: {exc}", "error")
                return redirect(url_for("owner_checkin"))

        rooms = db.table("rooms").select("*").eq("status", "available").order("name").execute().data or []
        return render_template(
            "checkin.html",
            rooms=rooms,
            default_due_date=(date.today() + timedelta(days=30)).isoformat(),
        )

    @app.route("/owner/tenants")
    @role_required("owner")
    def owner_tenants():
        db = get_admin_client()
        tenancies = hydrate_tenancies(
            db, db.table("tenancies").select("*").order("created_at", desc=True).execute().data or []
        )
        for t in tenancies:
            tenant = t.get("tenants") or {}
            room = t.get("rooms") or {}
            msg = (
                f"Halo {tenant.get('full_name') or 'Penghuni'}, ini info akun login Kost kamu:\n"
                f"Email: {tenant.get('email')}\n"
                f"Password: {tenant.get('initial_password') or '-'}\n"
                f"Kamar: {room.get('name') or '-'}"
            )
            t["wa_cred_link"] = build_wa_link(tenant.get("phone"), msg, owner_wa_default)
        return render_template("tenants.html", tenancies=tenancies)

    @app.route("/owner/tenants/<tenant_id>/checkout", methods=["POST"])
    @role_required("owner")
    def checkout_tenant(tenant_id: str):
        db = get_admin_client()
        tenancy_id = (request.form.get("tenancy_id") or "").strip()
        hard_delete = (request.form.get("mode") or "delete") == "delete"

        try:
            rows = db.table("tenants").select("*").eq("id", tenant_id).limit(1).execute().data or []
            if not rows:
                flash("Data penghuni tidak ditemukan.", "error")
                return redirect(url_for("owner_tenants"))
            tenant = rows[0]

            if tenancy_id:
                tenancies = db.table("tenancies").select("*").eq("id", tenancy_id).execute().data or []
            else:
                tenancies = db.table("tenancies").select("*").eq("tenant_id", tenant_id).execute().data or []

            room_ids = {t.get("room_id") for t in tenancies if t.get("room_id")}

            if tenancy_id:
                db.table("tenancies").update(
                    {"status": "ended", "end_date": date.today().isoformat()}
                ).eq("id", tenancy_id).execute()
            else:
                db.table("tenancies").update(
                    {"status": "ended", "end_date": date.today().isoformat()}
                ).eq("tenant_id", tenant_id).eq("status", "active").execute()

            _, auth_warning = delete_auth_user_safe(db, tenant.get("auth_user_id"), tenant.get("email"))
            if auth_warning:
                flash(auth_warning, "warning")

            if hard_delete:
                db.table("tenants").delete().eq("id", tenant_id).execute()
            else:
                db.table("tenants").update(
                    {"status": "inactive", "auth_user_id": None, "initial_password": None}
                ).eq("id", tenant_id).execute()

            for rid in room_ids:
                sync_room_status_from_tenancies(db, rid)

            flash(
                f"Penghuni {tenant.get('full_name') or tenant.get('email')} berhasil di-checkout, akun dihapus, dan status kamar diperbarui.",
                "success",
            )
        except Exception as exc:
            flash(f"Gagal checkout/hapus penghuni: {exc}", "error")

        return redirect(url_for("owner_tenants"))

    @app.route("/owner/tenants/<tenant_id>/reset-password", methods=["POST"])
    @role_required("owner")
    def reset_tenant_password(tenant_id: str):
        db = get_admin_client()
        new_password = (request.form.get("new_password") or "").strip() or generate_readable_password()
        if len(new_password) < 6:
            flash("Password baru minimal 6 karakter.", "error")
            return redirect(url_for("owner_tenants"))
        try:
            rows = db.table("tenants").select("*").eq("id", tenant_id).limit(1).execute().data or []
            if not rows:
                flash("Data penghuni tidak ditemukan.", "error")
                return redirect(url_for("owner_tenants"))
            tenant = rows[0]
            auth_user_id = upsert_auth_user_and_password(
                db,
                tenant["email"],
                new_password,
                tenant.get("full_name") or "Penghuni",
                tenant.get("auth_user_id"),
            )
            db.table("tenants").update(
                {"auth_user_id": auth_user_id, "initial_password": new_password}
            ).eq("id", tenant_id).execute()
            flash(f"Password {tenant['full_name']} diganti menjadi: {new_password}", "success")
        except Exception as exc:
            flash(f"Gagal reset password: {exc}", "error")
        return redirect(url_for("owner_tenants"))

    @app.route("/owner/maintenance")
    @role_required("owner")
    def owner_maintenance():
        db = get_admin_client()
        complaints = db.table("complaints").select("*").order("created_at", desc=True).execute().data or []
        return render_template("maintenance.html", complaints=complaints)

    @app.route("/owner/maintenance/<complaint_id>/resolve", methods=["POST"])
    @role_required("owner")
    def resolve_complaint(complaint_id: str):
        db = get_admin_client()
        try:
            db.table("complaints").update({"status": "resolved"}).eq("id", complaint_id).execute()
            flash("Komplain ditandai selesai.", "success")
        except Exception as exc:
            flash(f"Gagal memperbarui komplain: {exc}", "error")
        return redirect(url_for("owner_maintenance"))

    @app.route("/owner/maintenance/clear-resolved", methods=["POST"])
    @role_required("owner")
    def clear_resolved_complaints():
        db = get_admin_client()
        try:
            db.table("complaints").delete().eq("status", "resolved").execute()
            flash("Komplain selesai berhasil dibersihkan.", "success")
        except Exception as exc:
            flash(f"Gagal membersihkan komplain: {exc}", "error")
        return redirect(url_for("owner_maintenance"))

    @app.route("/owner/payments")
    @role_required("owner")
    def owner_payments():
        db = get_admin_client()
        invoices = db.table("invoices").select("*").order("due_date", desc=True).execute().data or []
        tenancy_ids = [i["tenancy_id"] for i in invoices if i.get("tenancy_id")]
        tenancies = (
            hydrate_tenancies(
                db, db.table("tenancies").select("*").in_("id", tenancy_ids).execute().data or []
            )
            if tenancy_ids
            else []
        )
        tenancy_map = {t["id"]: t for t in tenancies}
        enriched = []
        for inv in invoices:
            item = dict(inv)
            t = tenancy_map.get(inv.get("tenancy_id")) or {}
            item["tenancies"] = t
            tenant = t.get("tenants") or {}
            room = t.get("rooms") or {}
            proof_url = None
            if inv.get("proof_path"):
                try:
                    signed = db.storage.from_(payment_bucket).create_signed_url(inv["proof_path"], 3600)
                    proof_url = signed.get("signedURL") or signed.get("signed_url")
                except Exception:
                    proof_url = None
            item["proof_url"] = proof_url
            msg = (
                f"Halo {tenant.get('full_name') or 'Penghuni'}, pengingat tagihan kamar "
                f"{room.get('name') or '-'} sebesar Rp {float(inv.get('amount') or 0):,.0f} "
                f"jatuh tempo {inv.get('due_date') or '-'}."
            )
            item["wa_link"] = build_wa_link(tenant.get("phone"), msg, owner_wa_default)
            enriched.append(item)
        return render_template("payments.html", invoices=enriched)

    @app.route("/owner/payments/<invoice_id>/verify", methods=["POST"])
    @role_required("owner")
    def verify_invoice(invoice_id: str):
        db = get_admin_client()
        mode = (request.form.get("mode") or "full").strip()
        try:
            rows = (
                db.table("invoices")
                .select("id, amount, paid_amount, status")
                .eq("id", invoice_id)
                .limit(1)
                .execute()
                .data
                or []
            )
            if not rows:
                flash("Tagihan tidak ditemukan.", "error")
                return redirect(url_for("owner_payments"))
            inv = rows[0]
            total_bill = float(inv.get("amount") or 0)
            current_paid = float(inv.get("paid_amount") or 0)

            try:
                db.table("invoice_payments").update({"status": "verified"}).eq("invoice_id", invoice_id).eq(
                    "status", "pending"
                ).execute()
            except Exception:
                pass

            if mode == "full" or current_paid >= total_bill:
                new_paid = total_bill if total_bill > 0 else current_paid
                db.table("invoices").update({"status": "paid", "paid_amount": new_paid}).eq("id", invoice_id).execute()
                flash("Pembayaran diverifikasi (Lunas).", "success")
            else:
                db.table("invoices").update({"status": "partial"}).eq("id", invoice_id).execute()
                sisa = max(total_bill - current_paid, 0)
                flash(f"Cicilan diverifikasi. Sisa tagihan: Rp {sisa:,.0f}.", "success")
        except Exception as exc:
            flash(f"Gagal verifikasi: {exc}", "error")
        return redirect(url_for("owner_payments"))

    # ---------------- TENANT ROUTES ----------------

    def _get_tenant_tenancy(db: Client, tenant_id: str) -> dict | None:
        rows = (
            db.table("tenancies")
            .select("*")
            .eq("tenant_id", tenant_id)
            .eq("status", "active")
            .order("created_at", desc=True)
            .limit(1)
            .execute()
            .data
            or []
        )
        return hydrate_tenancies(db, rows)[0] if rows else None

    @app.route("/tenant/dashboard")
    @role_required("tenant")
    def tenant_dashboard():
        db = get_admin_client()
        user = current_user()
        tenancy = _get_tenant_tenancy(db, user.get("tenant_id", ""))
        available_rooms = (
            db.table("rooms").select("id, name, category, price").eq("status", "available").execute().data or []
        )
        invoices = (
            db.table("invoices")
            .select("*")
            .eq("tenancy_id", tenancy["id"])
            .order("due_date", desc=True)
            .execute()
            .data
            or []
            if tenancy
            else []
        )
        return render_template(
            "dashboard.html",
            tenancy=tenancy,
            available_rooms=available_rooms,
            invoices=invoices,
        )

    @app.route("/tenant/change-password", methods=["POST"])
    @role_required("tenant")
    def tenant_change_password():
        db = get_admin_client()
        user = current_user()
        current_password = (request.form.get("current_password") or "").strip()
        new_password = (request.form.get("new_password") or "").strip()
        confirm_password = (request.form.get("confirm_password") or "").strip()

        if not current_password or not new_password:
            flash("Password lama dan password baru wajib diisi.", "error")
            return redirect(url_for("tenant_dashboard"))

        if len(new_password) < 6:
            flash("Password baru minimal 6 karakter.", "error")
            return redirect(url_for("tenant_dashboard"))

        if new_password != confirm_password:
            flash("Konfirmasi password baru tidak cocok.", "error")
            return redirect(url_for("tenant_dashboard"))

        email = (user.get("email") or "").strip().lower()
        auth_user_id = user.get("id")
        tenant_id = user.get("tenant_id")

        try:
            auth_client = get_auth_client()
            verify_res = auth_client.auth.sign_in_with_password({"email": email, "password": current_password})
            if not getattr(verify_res, "user", None):
                flash("Password lama salah.", "error")
                return redirect(url_for("tenant_dashboard"))

            db.auth.admin.update_user_by_id(auth_user_id, {"password": new_password})
            if tenant_id:
                db.table("tenants").update({"initial_password": new_password}).eq("id", tenant_id).execute()

            flash("Password berhasil diganti.", "success")
        except Exception:
            flash("Gagal ganti password. Pastikan password lama benar.", "error")

        return redirect(url_for("tenant_dashboard"))

    @app.route("/tenant/rooms")
    @role_required("tenant")
    def tenant_rooms():
        db = get_admin_client()
        owner_wa = fetch_owner_phone(db, owner_wa_default)
        rooms = attach_room_photos(db, db.table("rooms").select("*").order("name").execute().data or [])
        for r in rooms:
            msg = (
                f"Halo Pemilik, saya tertarik menyewa kamar {r.get('name')} "
                f"({r.get('category')}, Rp {float(r.get('price') or 0):,.0f}/bln)."
            )
            r["wa_booking_link"] = build_wa_link(owner_wa, msg, owner_wa_default)
        return render_template("rooms.html", rooms=rooms)

    @app.route("/tenant/maintenance", methods=["GET", "POST"])
    @role_required("tenant")
    def tenant_maintenance():
        db = get_admin_client()
        user = current_user()
        tenancy = _get_tenant_tenancy(db, user.get("tenant_id", ""))
        if request.method == "POST":
            category = (request.form.get("category") or "kerusakan").strip()
            title = (request.form.get("title") or "").strip()
            description = (request.form.get("description") or "").strip()
            if category not in ("kerusakan", "tetangga"):
                category = "kerusakan"
            if not title or not description:
                flash("Judul dan deskripsi komplain wajib diisi.", "error")
                return redirect(url_for("tenant_maintenance"))
            try:
                db.table("complaints").insert(
                    {
                        "tenant_id": user.get("tenant_id"),
                        "room_id": tenancy.get("room_id") if tenancy else None,
                        "category": category,
                        "title": title,
                        "description": description,
                        "status": "open",
                    }
                ).execute()
                flash("Komplain berhasil dikirim.", "success")
            except Exception as exc:
                flash(f"Gagal mengirim komplain: {exc}", "error")
            return redirect(url_for("tenant_maintenance"))

        complaints = (
            db.table("complaints")
            .select("*")
            .eq("tenant_id", user.get("tenant_id", ""))
            .order("created_at", desc=True)
            .execute()
            .data
            or []
        )
        return render_template("maintenance.html", complaints=complaints)

    @app.route("/tenant/payments", methods=["GET", "POST"])
    @role_required("tenant")
    def tenant_payments():
        db = get_admin_client()
        user = current_user()
        tenancy = _get_tenant_tenancy(db, user.get("tenant_id", ""))
        if request.method == "POST":
            invoice_id = (request.form.get("invoice_id") or "").strip()
            file = request.files.get("proof")
            amount_raw = (request.form.get("amount") or "").replace(".", "").replace(",", ".").strip()

            if not invoice_id or not file or not file.filename:
                flash("Pilih tagihan dan file bukti pembayaran.", "error")
                return redirect(url_for("tenant_payments"))

            try:
                pay_amount = float(amount_raw)
                if pay_amount <= 0:
                    raise ValueError()
            except ValueError:
                flash("Nominal pembayaran/cicilan harus lebih dari 0.", "error")
                return redirect(url_for("tenant_payments"))

            try:
                inv_rows = (
                    db.table("invoices")
                    .select("id, amount, paid_amount, status")
                    .eq("id", invoice_id)
                    .limit(1)
                    .execute()
                    .data
                    or []
                )
                if not inv_rows:
                    flash("Tagihan tidak ditemukan.", "error")
                    return redirect(url_for("tenant_payments"))
                inv = inv_rows[0]
                total_bill = float(inv.get("amount") or 0)
                prev_paid = float(inv.get("paid_amount") or 0)
                remaining = max(total_bill - prev_paid, 0)

                if remaining > 0 and pay_amount > remaining * 1.05:
                    flash(
                        f"Nominal melebihi sisa tagihan (Rp {remaining:,.0f}). Sesuaikan dengan bukti transfer.",
                        "error",
                    )
                    return redirect(url_for("tenant_payments"))

                ext = os.path.splitext(file.filename)[1].lower() or ".jpg"
                unique_tag = secrets.token_hex(3)
                storage_path = f"{user.get('tenant_id')}/{invoice_id}-{unique_tag}{ext}"
                content = file.read()
                db.storage.from_(payment_bucket).upload(
                    storage_path,
                    content,
                    {"content-type": file.mimetype or "image/jpeg", "upsert": "true"},
                )

                try:
                    db.table("invoice_payments").insert(
                        {
                            "invoice_id": invoice_id,
                            "tenant_id": user.get("tenant_id"),
                            "amount": pay_amount,
                            "proof_path": storage_path,
                            "status": "pending",
                        }
                    ).execute()
                except Exception:
                    pass

                new_paid = prev_paid + pay_amount
                new_status = "pending" if (total_bill > 0 and new_paid >= total_bill) else "partial"
                db.table("invoices").update(
                    {
                        "proof_path": storage_path,
                        "paid_amount": new_paid,
                        "status": new_status,
                    }
                ).eq("id", invoice_id).execute()

                if new_status == "pending":
                    flash(
                        f"Bukti transfer Rp {pay_amount:,.0f} diunggah (tagihan terpenuhi, menunggu verifikasi pemilik).",
                        "success",
                    )
                else:
                    sisa_baru = max(total_bill - new_paid, 0)
                    flash(
                        f"Cicilan Rp {pay_amount:,.0f} diunggah. Sisa tagihan: Rp {sisa_baru:,.0f}.",
                        "success",
                    )
            except Exception as exc:
                flash(f"Gagal unggah bukti: {exc}", "error")
            return redirect(url_for("tenant_payments"))

        invoices = (
            db.table("invoices")
            .select("*")
            .eq("tenancy_id", tenancy["id"])
            .order("due_date", desc=True)
            .execute()
            .data
            or []
            if tenancy
            else []
        )
        for inv in invoices:
            total_bill = float(inv.get("amount") or 0)
            paid_amt = float(inv.get("paid_amount") or 0)
            inv["paid_amount"] = paid_amt
            inv["remaining_amount"] = max(total_bill - paid_amt, 0)
        return render_template("payments.html", invoices=invoices, tenancy=tenancy)

    return app


app = _create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)