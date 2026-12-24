import os
from dotenv import load_dotenv
from supabase import Client, create_client

load_dotenv(override=True)

SUPABASE_URL = os.getenv("SUPABASE_URL", "").strip()
SUPABASE_ANON_KEY = os.getenv("SUPABASE_ANON_KEY", "").strip()
SUPABASE_SERVICE_ROLE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()

if not SUPABASE_URL:
    raise RuntimeError("SUPABASE_URL belum diatur di .env")

if not SUPABASE_SERVICE_ROLE_KEY:
    raise RuntimeError("SUPABASE_SERVICE_ROLE_KEY belum diatur di .env")

if not SUPABASE_ANON_KEY:
    raise RuntimeError("SUPABASE_ANON_KEY belum diatur di .env")

# Client untuk operasi backend/CRUD (bypass RLS sesuai kebutuhan owner dashboard)
supabase_admin: Client = create_client(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY)

# Client untuk autentikasi user (sign_in_with_password)
supabase_auth: Client = create_client(SUPABASE_URL, SUPABASE_ANON_KEY)

# Alias kompatibilitas jika ada import lama
supabase_client: Client = supabase_admin