-- ============================================================================
-- Schema & Row Level Security (RLS) untuk Aplikasi Pesan Anonim Zero-Knowledge
-- Host: https://ngl.tahuwalik.site
-- Jalankan seluruh script ini di Supabase Dashboard -> SQL Editor
-- ============================================================================

-- Pastikan generator UUID tersedia
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ----------------------------------------------------------------------------
-- 1. Tabel profiles
--    Menyimpan identitas publik (username, public_key) dan private key user
--    yang SUDAH terenkripsi di browser dengan PBKDF2-SHA256 + AES-GCM 256.
--    Admin/DB tidak pernah melihat password asli maupun private key plaintext.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.profiles (
  id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  username text NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9_]{3,24}$'),
  public_key text NOT NULL CHECK (char_length(public_key) BETWEEN 100 AND 4096),
  encrypted_private_key text NOT NULL CHECK (char_length(encrypted_private_key) BETWEEN 100 AND 8192),
  private_key_salt text NOT NULL CHECK (char_length(private_key_salt) BETWEEN 16 AND 128),
  private_key_iv text NOT NULL CHECK (char_length(private_key_iv) BETWEEN 12 AND 64),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_profiles_username
  ON public.profiles (username);

-- ----------------------------------------------------------------------------
-- 2. Tabel messages
--    Hanya menyimpan ciphertext hasil hybrid encryption (RSA-OAEP + AES-GCM).
--    Tidak ada kolom plaintext, IP, email, maupun identitas pengirim.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.messages (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  recipient_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  encrypted_content text NOT NULL CHECK (char_length(encrypted_content) BETWEEN 1 AND 8000),
  encrypted_key text NOT NULL CHECK (char_length(encrypted_key) BETWEEN 1 AND 2048),
  iv text NOT NULL CHECK (char_length(iv) BETWEEN 12 AND 64),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_messages_recipient_created_at
  ON public.messages (recipient_id, created_at DESC);

-- ----------------------------------------------------------------------------
-- 3. Aktifkan Row Level Security (RLS)
-- ----------------------------------------------------------------------------
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.messages ENABLE ROW LEVEL SECURITY;

-- ----------------------------------------------------------------------------
-- 4. Column-level Privileges (Defense in Depth)
--    - Pengunjung anonim (send.html) HANYA boleh membaca id, username, public_key.
--      encrypted_private_key, salt, dan iv TIDAK bisa dibaca oleh anon.
--    - Pengirim anonim HANYA boleh INSERT ke messages (tidak bisa SELECT/DELETE).
-- ----------------------------------------------------------------------------
REVOKE ALL ON public.profiles FROM anon, authenticated;
GRANT SELECT (id, username, public_key) ON public.profiles TO anon;
GRANT SELECT (id, username, public_key, encrypted_private_key, private_key_salt, private_key_iv, created_at)
  ON public.profiles TO authenticated;
GRANT INSERT (id, username, public_key, encrypted_private_key, private_key_salt, private_key_iv)
  ON public.profiles TO authenticated;
GRANT DELETE ON public.profiles TO authenticated;

REVOKE ALL ON public.messages FROM anon, authenticated;
GRANT INSERT (recipient_id, encrypted_content, encrypted_key, iv)
  ON public.messages TO anon, authenticated;
GRANT SELECT (id, recipient_id, encrypted_content, encrypted_key, iv, created_at)
  ON public.messages TO authenticated;
GRANT DELETE ON public.messages TO authenticated;

-- ----------------------------------------------------------------------------
-- 5. Kebijakan RLS untuk tabel profiles
-- ----------------------------------------------------------------------------
DROP POLICY IF EXISTS "profiles_anon_read_public_key" ON public.profiles;
CREATE POLICY "profiles_anon_read_public_key"
  ON public.profiles
  FOR SELECT
  TO anon
  USING (true);

DROP POLICY IF EXISTS "profiles_auth_read_own" ON public.profiles;
CREATE POLICY "profiles_auth_read_own"
  ON public.profiles
  FOR SELECT
  TO authenticated
  USING (auth.uid() = id);

DROP POLICY IF EXISTS "profiles_auth_insert_own" ON public.profiles;
CREATE POLICY "profiles_auth_insert_own"
  ON public.profiles
  FOR INSERT
  TO authenticated
  WITH CHECK (auth.uid() = id);

DROP POLICY IF EXISTS "profiles_auth_delete_own" ON public.profiles;
CREATE POLICY "profiles_auth_delete_own"
  ON public.profiles
  FOR DELETE
  TO authenticated
  USING (auth.uid() = id);

-- ----------------------------------------------------------------------------
-- 6. Kebijakan RLS untuk tabel messages
--    - Siapa saja (anon/authenticated) dapat mengirim ciphertext ke recipient_id
--      yang valid (divalidasi foreign key ke public.profiles).
--    - Hanya pemilik (auth.uid() = recipient_id) yang dapat membaca & menghapus.
--    - Tidak ada kebijakan UPDATE karena pesan bersifat immutable sampai hangus.
-- ----------------------------------------------------------------------------
DROP POLICY IF EXISTS "messages_public_insert_encrypted" ON public.messages;
CREATE POLICY "messages_public_insert_encrypted"
  ON public.messages
  FOR INSERT
  TO anon, authenticated
  WITH CHECK (true);

DROP POLICY IF EXISTS "messages_owner_select" ON public.messages;
CREATE POLICY "messages_owner_select"
  ON public.messages
  FOR SELECT
  TO authenticated
  USING (auth.uid() = recipient_id);

DROP POLICY IF EXISTS "messages_owner_delete" ON public.messages;
CREATE POLICY "messages_owner_delete"
  ON public.messages
  FOR DELETE
  TO authenticated
  USING (auth.uid() = recipient_id);
