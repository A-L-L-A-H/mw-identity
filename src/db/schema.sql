-- mw-identity multi-tenant PostgreSQL 17 schema
-- Executed atomically via src/db/migrate.ts

-- ===== app role (non-owner, subject to RLS) =====
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'mw_identity_app') THEN
    CREATE ROLE mw_identity_app NOINHERIT LOGIN;
  END IF;
END $$;

-- ===== enum types =====
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'membership_role') THEN
    CREATE TYPE membership_role AS ENUM ('owner', 'admin', 'member', 'viewer');
  END IF;
END $$;

-- ===== system_meta (bootstrap lock & schema metadata) =====
CREATE TABLE IF NOT EXISTS system_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ===== jwks_keys (RS256 key rotation) =====
CREATE TABLE IF NOT EXISTS jwks_keys (
  id BIGSERIAL PRIMARY KEY,
  kid TEXT NOT NULL UNIQUE,
  private_key_pem TEXT NOT NULL,
  public_key_pem TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'retiring', 'retired')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  retired_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_jwks_keys_status ON jwks_keys(status, expires_at);

-- ===== tenants =====
CREATE TABLE IF NOT EXISTS tenants (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'deleted')),
  settings JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_tenants_slug ON tenants(slug);

-- ===== users =====
CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email TEXT NOT NULL,
  email_verified BOOLEAN NOT NULL DEFAULT false,
  password_hash TEXT NOT NULL,
  name TEXT,
  locale TEXT NOT NULL DEFAULT 'id',
  is_platform_admin BOOLEAN NOT NULL DEFAULT false,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'deleted')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_users_email ON users(email) WHERE status <> 'deleted';

-- ===== memberships (user + tenant + role) =====
CREATE TABLE IF NOT EXISTS memberships (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  role membership_role NOT NULL DEFAULT 'member',
  joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  invited_by UUID REFERENCES users(id),
  UNIQUE (user_id, tenant_id)
);

CREATE INDEX IF NOT EXISTS idx_memberships_tenant ON memberships(tenant_id);
CREATE INDEX IF NOT EXISTS idx_memberships_user ON memberships(user_id);

-- ===== api_keys (scoped per tenant / app / scopes) =====
CREATE TABLE IF NOT EXISTS api_keys (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  app_id TEXT NOT NULL DEFAULT 'default',
  label TEXT NOT NULL,
  prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  last4 TEXT NOT NULL,
  scopes TEXT[] NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked', 'expired')),
  expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at TIMESTAMPTZ,
  last_used_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON api_keys(tenant_id);
CREATE INDEX IF NOT EXISTS idx_api_keys_app ON api_keys(tenant_id, app_id);
CREATE INDEX IF NOT EXISTS idx_api_keys_user ON api_keys(user_id);
CREATE INDEX IF NOT EXISTS idx_api_keys_status ON api_keys(status) WHERE status = 'active';

-- ===== oauth2 clients =====
CREATE TABLE IF NOT EXISTS oauth_clients (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  client_id TEXT NOT NULL UNIQUE,
  client_secret_hash TEXT NOT NULL,
  name TEXT NOT NULL,
  redirect_uris TEXT[] NOT NULL DEFAULT '{}',
  scopes TEXT[] NOT NULL DEFAULT '{}',
  grant_types TEXT[] NOT NULL DEFAULT '{"authorization_code","refresh_token"}',
  token_endpoint_auth_method TEXT NOT NULL DEFAULT 'client_secret_post',
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'deleted')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_oauth_clients_tenant ON oauth_clients(tenant_id);

-- ===== oauth2 authorization codes (PKCE) =====
CREATE TABLE IF NOT EXISTS oauth_authorization_codes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  client_id UUID NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL UNIQUE,
  code_challenge TEXT NOT NULL,
  code_challenge_method TEXT NOT NULL CHECK (code_challenge_method IN ('S256', 'plain')),
  scopes TEXT[] NOT NULL DEFAULT '{}',
  redirect_uri TEXT NOT NULL,
  nonce TEXT,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_oauth_auth_codes_client ON oauth_authorization_codes(client_id);
CREATE INDEX IF NOT EXISTS idx_oauth_auth_codes_expires ON oauth_authorization_codes(expires_at) WHERE consumed_at IS NULL;

-- ===== oauth2 tokens =====
CREATE TABLE IF NOT EXISTS oauth_tokens (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  client_id UUID NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  access_token_hash TEXT NOT NULL UNIQUE,
  refresh_token_hash TEXT,
  scopes TEXT[] NOT NULL DEFAULT '{}',
  access_expires_at TIMESTAMPTZ NOT NULL,
  refresh_expires_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_oauth_tokens_client ON oauth_tokens(client_id);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_user ON oauth_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_refresh ON oauth_tokens(refresh_token_hash) WHERE refresh_token_hash IS NOT NULL;

-- ===== audit_log (append-only, SHA-256 hash-chained) =====
CREATE TABLE IF NOT EXISTS audit_log (
  id BIGSERIAL PRIMARY KEY,
  tenant_id UUID REFERENCES tenants(id) ON DELETE SET NULL,
  user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  action TEXT NOT NULL,
  target_type TEXT,
  target_id UUID,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  request_id UUID,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_audit_log_tenant ON audit_log(tenant_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_log_user ON audit_log(user_id);

-- ===== identity_ledger (append-only double-entry journal, SUM(delta)=0 per tx_id) =====
CREATE TABLE IF NOT EXISTS identity_ledger (
  id BIGSERIAL PRIMARY KEY,
  tx_id UUID NOT NULL,
  leg SMALLINT NOT NULL CHECK (leg IN (0, 1)),
  account TEXT NOT NULL,
  delta INTEGER NOT NULL CHECK (delta IN (-1, 1)),
  tenant_id UUID REFERENCES tenants(id) ON DELETE SET NULL,
  actor_id UUID REFERENCES users(id) ON DELETE SET NULL,
  action TEXT NOT NULL,
  ref_type TEXT,
  ref_id UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tx_id, leg)
);

CREATE INDEX IF NOT EXISTS idx_identity_ledger_tenant ON identity_ledger(tenant_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_identity_ledger_tx ON identity_ledger(tx_id);

-- ===== append-only enforcement triggers =====
CREATE OR REPLACE FUNCTION reject_ledger_mutation() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% is append-only and immutable', TG_TABLE_NAME;
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_log_immutable ON audit_log;
CREATE TRIGGER trg_audit_log_immutable
  BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION reject_ledger_mutation();

DROP TRIGGER IF EXISTS trg_identity_ledger_immutable ON identity_ledger;
CREATE TRIGGER trg_identity_ledger_immutable
  BEFORE UPDATE OR DELETE ON identity_ledger
  FOR EACH ROW EXECUTE FUNCTION reject_ledger_mutation();

-- ===== updated_at trigger =====
CREATE OR REPLACE FUNCTION set_updated_at() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_tenants_updated ON tenants;
CREATE TRIGGER trg_tenants_updated BEFORE UPDATE ON tenants FOR EACH ROW EXECUTE FUNCTION set_updated_at();

DROP TRIGGER IF EXISTS trg_users_updated ON users;
CREATE TRIGGER trg_users_updated BEFORE UPDATE ON users FOR EACH ROW EXECUTE FUNCTION set_updated_at();

DROP TRIGGER IF EXISTS trg_oauth_clients_updated ON oauth_clients;
CREATE TRIGGER trg_oauth_clients_updated BEFORE UPDATE ON oauth_clients FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ===== RLS policies (enforced on non-owner mw_identity_app role) =====
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE oauth_clients ENABLE ROW LEVEL SECURITY;
ALTER TABLE oauth_authorization_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE oauth_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity_ledger ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_tenants ON tenants;
CREATE POLICY tenant_isolation_tenants ON tenants
  USING (id::text = current_setting('app.tenant_id', true))
  WITH CHECK (id::text = current_setting('app.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation_users ON users;
CREATE POLICY tenant_isolation_users ON users
  USING (
    id IN (
      SELECT user_id FROM memberships
      WHERE tenant_id::text = current_setting('app.tenant_id', true)
    )
  );

DROP POLICY IF EXISTS tenant_isolation_memberships ON memberships;
CREATE POLICY tenant_isolation_memberships ON memberships
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation_api_keys ON api_keys;
CREATE POLICY tenant_isolation_api_keys ON api_keys
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation_oauth_clients ON oauth_clients;
CREATE POLICY tenant_isolation_oauth_clients ON oauth_clients
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation_oauth_auth_codes ON oauth_authorization_codes;
CREATE POLICY tenant_isolation_oauth_auth_codes ON oauth_authorization_codes
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation_oauth_tokens ON oauth_tokens;
CREATE POLICY tenant_isolation_oauth_tokens ON oauth_tokens
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation_audit_log_select ON audit_log;
CREATE POLICY tenant_isolation_audit_log_select ON audit_log FOR SELECT
  USING (tenant_id::text = current_setting('app.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation_audit_log_insert ON audit_log;
CREATE POLICY tenant_isolation_audit_log_insert ON audit_log FOR INSERT
  WITH CHECK (tenant_id IS NULL OR tenant_id::text = current_setting('app.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation_identity_ledger_select ON identity_ledger;
CREATE POLICY tenant_isolation_identity_ledger_select ON identity_ledger FOR SELECT
  USING (tenant_id::text = current_setting('app.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation_identity_ledger_insert ON identity_ledger;
CREATE POLICY tenant_isolation_identity_ledger_insert ON identity_ledger FOR INSERT
  WITH CHECK (tenant_id IS NULL OR tenant_id::text = current_setting('app.tenant_id', true));

-- ===== SECURITY DEFINER double-entry audit + cross-tenant auth lookups =====
CREATE OR REPLACE FUNCTION fn_append_audit_ledger(
  p_tenant_id UUID,
  p_user_id UUID,
  p_action TEXT,
  p_target_type TEXT,
  p_target_id UUID,
  p_metadata JSONB,
  p_debit_account TEXT,
  p_credit_account TEXT,
  p_request_id UUID DEFAULT NULL
) RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER AS $$
DECLARE
  v_prev_hash TEXT;
  v_entry_hash TEXT;
  v_tx_id UUID;
  v_req_id UUID;
BEGIN
  PERFORM pg_advisory_xact_lock(7741239);
  SELECT entry_hash INTO v_prev_hash FROM audit_log ORDER BY id DESC LIMIT 1;
  IF v_prev_hash IS NULL THEN
    v_prev_hash := repeat('0', 64);
  END IF;

  v_req_id := COALESCE(p_request_id, gen_random_uuid());
  v_entry_hash := encode(
    sha256(convert_to(
      v_prev_hash || '|' || COALESCE(p_tenant_id::text, '') || '|' || COALESCE(p_user_id::text, '') || '|' ||
      p_action || '|' || COALESCE(p_target_type, '') || '|' || COALESCE(p_target_id::text, '') || '|' ||
      COALESCE(p_metadata::text, '{}'),
      'UTF8'
    )),
    'hex'
  );

  INSERT INTO audit_log (tenant_id, user_id, action, target_type, target_id, metadata, request_id, prev_hash, entry_hash)
  VALUES (p_tenant_id, p_user_id, p_action, p_target_type, p_target_id, COALESCE(p_metadata, '{}'::jsonb), v_req_id, v_prev_hash, v_entry_hash);

  v_tx_id := gen_random_uuid();
  INSERT INTO identity_ledger (tx_id, leg, account, delta, tenant_id, actor_id, action, ref_type, ref_id)
  VALUES
    (v_tx_id, 0, p_debit_account, -1, p_tenant_id, p_user_id, p_action, p_target_type, p_target_id),
    (v_tx_id, 1, p_credit_account, 1, p_tenant_id, p_user_id, p_action, p_target_type, p_target_id);

  RETURN v_tx_id;
END;
$$;

CREATE OR REPLACE FUNCTION fn_claim_bootstrap(
  p_email TEXT,
  p_password_hash TEXT,
  p_tenant_slug TEXT,
  p_tenant_name TEXT
) RETURNS TABLE(user_id UUID, tenant_id UUID) LANGUAGE plpgsql SECURITY DEFINER AS $$
DECLARE
  v_user_id UUID;
  v_tenant_id UUID;
BEGIN
  INSERT INTO system_meta (key, value) VALUES ('bootstrap_claimed', now()::text)
  ON CONFLICT (key) DO NOTHING;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'BOOTSTRAP_LOCKED';
  END IF;

  INSERT INTO tenants (slug, name) VALUES (p_tenant_slug, p_tenant_name) RETURNING id INTO v_tenant_id;
  INSERT INTO users (email, email_verified, password_hash, name, is_platform_admin) VALUES (lower(p_email), true, p_password_hash, p_tenant_name, true) RETURNING id INTO v_user_id;
  INSERT INTO memberships (user_id, tenant_id, role) VALUES (v_user_id, v_tenant_id, 'owner');

  PERFORM fn_append_audit_ledger(
    v_tenant_id, v_user_id, 'bootstrap_claimed', 'tenant', v_tenant_id,
    jsonb_build_object('email', lower(p_email), 'slug', p_tenant_slug),
    'system:genesis', 'tenant:' || v_tenant_id::text || ':owner'
  );

  RETURN QUERY SELECT v_user_id, v_tenant_id;
END;
$$;

CREATE OR REPLACE FUNCTION fn_register_user(
  p_email TEXT,
  p_password_hash TEXT,
  p_name TEXT,
  p_tenant_slug TEXT,
  p_tenant_name TEXT
) RETURNS TABLE(user_id UUID, tenant_id UUID, tenant_slug TEXT) LANGUAGE plpgsql SECURITY DEFINER AS $$
DECLARE
  v_user_id UUID;
  v_tenant_id UUID;
BEGIN
  IF EXISTS (SELECT 1 FROM users WHERE email = lower(p_email) AND status <> 'deleted') THEN
    RAISE EXCEPTION 'EMAIL_EXISTS';
  END IF;
  IF EXISTS (SELECT 1 FROM tenants WHERE slug = p_tenant_slug) THEN
    RAISE EXCEPTION 'TENANT_SLUG_EXISTS';
  END IF;

  INSERT INTO tenants (slug, name) VALUES (p_tenant_slug, p_tenant_name) RETURNING id INTO v_tenant_id;
  INSERT INTO users (email, password_hash, name) VALUES (lower(p_email), p_password_hash, p_name) RETURNING id INTO v_user_id;
  INSERT INTO memberships (user_id, tenant_id, role) VALUES (v_user_id, v_tenant_id, 'owner');

  PERFORM fn_append_audit_ledger(
    v_tenant_id, v_user_id, 'user_registered', 'user', v_user_id,
    jsonb_build_object('email', lower(p_email), 'tenant_slug', p_tenant_slug),
    'system:registration', 'tenant:' || v_tenant_id::text || ':member:' || v_user_id::text
  );

  RETURN QUERY SELECT v_user_id, v_tenant_id, p_tenant_slug;
END;
$$;

CREATE OR REPLACE FUNCTION fn_lookup_user_for_login(
  p_email TEXT,
  p_tenant_slug TEXT DEFAULT NULL
) RETURNS TABLE(
  user_id UUID, email TEXT, name TEXT, locale TEXT, password_hash TEXT, is_platform_admin BOOLEAN,
  tenant_id UUID, tenant_slug TEXT, role membership_role
) LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  RETURN QUERY
  SELECT u.id, u.email, u.name, u.locale, u.password_hash, u.is_platform_admin, t.id, t.slug, m.role
  FROM users u
  JOIN memberships m ON m.user_id = u.id
  JOIN tenants t ON t.id = m.tenant_id
  WHERE u.email = lower(p_email)
    AND u.status = 'active'
    AND t.status = 'active'
    AND (p_tenant_slug IS NULL OR t.slug = p_tenant_slug)
  ORDER BY m.joined_at ASC
  LIMIT 1;
END;
$$;

CREATE OR REPLACE FUNCTION fn_create_tenant_with_owner(
  p_user_id UUID,
  p_slug TEXT,
  p_name TEXT,
  p_settings JSONB DEFAULT '{}'::jsonb
) RETURNS SETOF tenants LANGUAGE plpgsql SECURITY DEFINER AS $$
DECLARE
  v_tenant tenants%ROWTYPE;
BEGIN
  IF EXISTS (SELECT 1 FROM tenants WHERE slug = p_slug) THEN
    RAISE EXCEPTION 'TENANT_SLUG_EXISTS';
  END IF;
  INSERT INTO tenants (slug, name, settings) VALUES (p_slug, p_name, COALESCE(p_settings, '{}'::jsonb)) RETURNING * INTO v_tenant;
  INSERT INTO memberships (user_id, tenant_id, role, invited_by) VALUES (p_user_id, v_tenant.id, 'owner', p_user_id);

  PERFORM fn_append_audit_ledger(
    v_tenant.id, p_user_id, 'tenant_created', 'tenant', v_tenant.id,
    jsonb_build_object('slug', p_slug, 'name', p_name),
    'system:tenants', 'tenant:' || v_tenant.id::text || ':active'
  );

  RETURN NEXT v_tenant;
END;
$$;

CREATE OR REPLACE FUNCTION fn_list_user_tenants(p_user_id UUID)
RETURNS TABLE(id UUID, slug TEXT, name TEXT, status TEXT, settings JSONB, role membership_role, created_at TIMESTAMPTZ, updated_at TIMESTAMPTZ)
LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  RETURN QUERY
  SELECT t.id, t.slug, t.name, t.status, t.settings, m.role, t.created_at, t.updated_at
  FROM tenants t
  JOIN memberships m ON m.tenant_id = t.id
  WHERE m.user_id = p_user_id AND t.status <> 'deleted'
  ORDER BY t.created_at DESC;
END;
$$;

CREATE OR REPLACE FUNCTION fn_list_all_tenants()
RETURNS TABLE(id UUID, slug TEXT, name TEXT, status TEXT, settings JSONB, created_at TIMESTAMPTZ, updated_at TIMESTAMPTZ)
LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  RETURN QUERY
  SELECT t.id, t.slug, t.name, t.status, t.settings, t.created_at, t.updated_at
  FROM tenants t
  ORDER BY t.created_at DESC;
END;
$$;

CREATE OR REPLACE FUNCTION fn_check_membership(p_user_id UUID, p_tenant_id UUID)
RETURNS TABLE(role membership_role) LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  RETURN QUERY
  SELECT m.role FROM memberships m
  JOIN tenants t ON t.id = m.tenant_id
  WHERE m.user_id = p_user_id AND m.tenant_id = p_tenant_id AND t.status = 'active';
END;
$$;

CREATE OR REPLACE FUNCTION fn_invite_or_link_user(
  p_tenant_id UUID,
  p_email TEXT,
  p_placeholder_hash TEXT,
  p_role membership_role,
  p_invited_by UUID
) RETURNS SETOF memberships LANGUAGE plpgsql SECURITY DEFINER AS $$
DECLARE
  v_user_id UUID;
  v_row memberships%ROWTYPE;
BEGIN
  SELECT id INTO v_user_id FROM users WHERE email = lower(p_email) AND status <> 'deleted' LIMIT 1;
  IF v_user_id IS NULL THEN
    INSERT INTO users (email, password_hash) VALUES (lower(p_email), p_placeholder_hash) RETURNING id INTO v_user_id;
  END IF;

  INSERT INTO memberships (user_id, tenant_id, role, invited_by)
  VALUES (v_user_id, p_tenant_id, p_role, p_invited_by)
  ON CONFLICT (user_id, tenant_id) DO UPDATE SET role = EXCLUDED.role, invited_by = EXCLUDED.invited_by
  RETURNING * INTO v_row;

  PERFORM fn_append_audit_ledger(
    p_tenant_id, p_invited_by, 'user_invited', 'membership', v_row.id,
    jsonb_build_object('email', lower(p_email), 'role', p_role::text, 'user_id', v_user_id),
    'tenant:' || p_tenant_id::text || ':invitations', 'tenant:' || p_tenant_id::text || ':member:' || v_user_id::text
  );

  RETURN NEXT v_row;
END;
$$;

CREATE OR REPLACE FUNCTION fn_lookup_oauth_client(p_client_id TEXT)
RETURNS SETOF oauth_clients LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  RETURN QUERY
  SELECT c.* FROM oauth_clients c
  JOIN tenants t ON t.id = c.tenant_id
  WHERE c.client_id = p_client_id AND c.status = 'active' AND t.status = 'active';
END;
$$;

CREATE OR REPLACE FUNCTION fn_consume_auth_code(p_code_hash TEXT, p_client_uuid UUID)
RETURNS SETOF oauth_authorization_codes LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  RETURN QUERY
  UPDATE oauth_authorization_codes
  SET consumed_at = now()
  WHERE code_hash = p_code_hash AND client_id = p_client_uuid AND consumed_at IS NULL AND expires_at > now()
  RETURNING *;
END;
$$;

CREATE OR REPLACE FUNCTION fn_rotate_refresh_token(p_refresh_hash TEXT, p_client_uuid UUID)
RETURNS SETOF oauth_tokens LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  RETURN QUERY
  UPDATE oauth_tokens
  SET revoked_at = now()
  WHERE refresh_token_hash = p_refresh_hash AND client_id = p_client_uuid AND revoked_at IS NULL AND refresh_expires_at > now()
  RETURNING *;
END;
$$;

CREATE OR REPLACE FUNCTION fn_introspect_oauth_token(p_token_hash TEXT, p_client_uuid UUID)
RETURNS SETOF oauth_tokens LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  RETURN QUERY
  SELECT * FROM oauth_tokens
  WHERE access_token_hash = p_token_hash AND client_id = p_client_uuid AND revoked_at IS NULL AND access_expires_at > now();
END;
$$;

CREATE OR REPLACE FUNCTION fn_is_token_revoked(p_token_hash TEXT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER AS $$
DECLARE
  v_revoked BOOLEAN;
BEGIN
  SELECT (revoked_at IS NOT NULL) INTO v_revoked FROM oauth_tokens WHERE access_token_hash = p_token_hash LIMIT 1;
  RETURN COALESCE(v_revoked, false);
END;
$$;

CREATE OR REPLACE FUNCTION fn_revoke_oauth_token(p_token_hash TEXT, p_client_uuid UUID)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER AS $$
DECLARE
  v_tenant_id UUID;
  v_user_id UUID;
BEGIN
  UPDATE oauth_tokens
  SET revoked_at = now()
  WHERE (access_token_hash = p_token_hash OR refresh_token_hash = p_token_hash) AND client_id = p_client_uuid AND revoked_at IS NULL
  RETURNING tenant_id, user_id INTO v_tenant_id, v_user_id;

  IF v_tenant_id IS NOT NULL THEN
    PERFORM fn_append_audit_ledger(
      v_tenant_id, v_user_id, 'oauth_token_revoked', 'oauth_client', p_client_uuid,
      jsonb_build_object('client_uuid', p_client_uuid),
      'oauth:active_token', 'oauth:revoked_token'
    );
  END IF;
  RETURN v_tenant_id;
END;
$$;

CREATE OR REPLACE FUNCTION fn_lookup_user_profile(p_user_id UUID)
RETURNS TABLE(id UUID, email TEXT, email_verified BOOLEAN, name TEXT, locale TEXT)
LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  RETURN QUERY
  SELECT u.id, u.email, u.email_verified, u.name, u.locale
  FROM users u
  WHERE u.id = p_user_id AND u.status = 'active';
END;
$$;

-- Consumers need the platform-admin flag on every token they verify, so the
-- privilege is carried by the token itself instead of a separate lookup.
CREATE OR REPLACE FUNCTION fn_lookup_user_platform_admin(p_user_id UUID)
RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER AS $$
  SELECT COALESCE(
    (SELECT u.is_platform_admin FROM users u WHERE u.id = p_user_id AND u.status = 'active'),
    false
  );
$$;

CREATE OR REPLACE FUNCTION fn_introspect_api_key(p_key_hash TEXT)
RETURNS TABLE(
  key_id UUID, tenant_id UUID, tenant_slug TEXT, tenant_name TEXT,
  user_id UUID, app_id TEXT, label TEXT, prefix TEXT, last4 TEXT,
  scopes TEXT[], expires_at TIMESTAMPTZ
) LANGUAGE plpgsql SECURITY DEFINER AS $$
DECLARE
  v_id UUID;
BEGIN
  SELECT ak.id INTO v_id
  FROM api_keys ak
  JOIN tenants t ON t.id = ak.tenant_id
  WHERE ak.key_hash = p_key_hash
    AND ak.status = 'active'
    AND t.status = 'active'
    AND (ak.expires_at IS NULL OR ak.expires_at > now())
  LIMIT 1;

  IF v_id IS NULL THEN
    RETURN;
  END IF;

  UPDATE api_keys SET last_used_at = now() WHERE id = v_id;

  RETURN QUERY
  SELECT ak.id, t.id, t.slug, t.name, ak.user_id, ak.app_id, ak.label, ak.prefix, ak.last4, ak.scopes, ak.expires_at
  FROM api_keys ak
  JOIN tenants t ON t.id = ak.tenant_id
  WHERE ak.id = v_id;
END;
$$;

-- ===== grants to app role =====
GRANT USAGE ON SCHEMA public TO mw_identity_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON tenants, users, memberships, api_keys, oauth_clients, oauth_authorization_codes, oauth_tokens, jwks_keys TO mw_identity_app;
GRANT SELECT, INSERT ON audit_log, identity_ledger TO mw_identity_app;
GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO mw_identity_app;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO mw_identity_app;
