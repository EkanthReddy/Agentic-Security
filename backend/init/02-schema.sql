CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE TABLE tenants (id text PRIMARY KEY, name text NOT NULL, plan text NOT NULL DEFAULT 'starter', billing_status text NOT NULL DEFAULT 'trial', trial_ends_at timestamptz NOT NULL DEFAULT (now()+interval '14 days'), stripe_customer_id text, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE users (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id text NOT NULL REFERENCES tenants(id), email text NOT NULL UNIQUE, password_hash text NOT NULL, role text NOT NULL DEFAULT 'owner', created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE events (event_id text NOT NULL, tenant_id text NOT NULL REFERENCES tenants(id), ts timestamptz NOT NULL, username text NOT NULL, src_ip text NOT NULL, action text NOT NULL, resource text NOT NULL, result text NOT NULL, stage text NOT NULL, raw jsonb NOT NULL DEFAULT '{}', source text NOT NULL, PRIMARY KEY (tenant_id,event_id));
CREATE INDEX events_tenant_ts_idx ON events(tenant_id,ts DESC);
CREATE INDEX events_tenant_user_idx ON events(tenant_id,username,ts DESC);
CREATE TABLE alerts (id text NOT NULL, tenant_id text NOT NULL REFERENCES tenants(id), username text NOT NULL, ip text NOT NULL, score integer NOT NULL, severity text NOT NULL, evidence jsonb NOT NULL, first_seen timestamptz NOT NULL, status text NOT NULL DEFAULT 'open', deception boolean NOT NULL DEFAULT false, PRIMARY KEY (tenant_id,id));
CREATE TABLE decoys (id text NOT NULL, tenant_id text NOT NULL REFERENCES tenants(id), type text NOT NULL, resource text NOT NULL, placement_notes text NOT NULL DEFAULT '', PRIMARY KEY (tenant_id,id));
CREATE TABLE integrations (id text PRIMARY KEY, tenant_id text NOT NULL REFERENCES tenants(id), provider text NOT NULL, label text NOT NULL, key_hash text NOT NULL UNIQUE, status text NOT NULL DEFAULT 'awaiting_events', last_seen_at timestamptz, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE detection_configs (tenant_id text NOT NULL REFERENCES tenants(id), key text NOT NULL, value integer NOT NULL, PRIMARY KEY (tenant_id,key));
CREATE TABLE playbook_runs (id text NOT NULL, tenant_id text NOT NULL REFERENCES tenants(id), playbook_id text NOT NULL, status text NOT NULL, payload jsonb NOT NULL, dedupe_key text, created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (tenant_id,id), UNIQUE (tenant_id,dedupe_key));
CREATE TABLE action_audit (id bigserial PRIMARY KEY, tenant_id text NOT NULL REFERENCES tenants(id), actor text NOT NULL, action text NOT NULL, params jsonb NOT NULL, result jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
DO $$ DECLARE tbl text; BEGIN
  FOREACH tbl IN ARRAY ARRAY['tenants','events','alerts','decoys','detection_configs','playbook_runs','action_audit'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',tbl);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY',tbl);
  END LOOP;
END $$;
CREATE POLICY tenant_isolation ON tenants USING (id=current_setting('app.tenant_id',true)) WITH CHECK (id=current_setting('app.tenant_id',true));
CREATE POLICY tenant_isolation ON events USING (tenant_id=current_setting('app.tenant_id',true)) WITH CHECK (tenant_id=current_setting('app.tenant_id',true));
CREATE POLICY tenant_isolation ON alerts USING (tenant_id=current_setting('app.tenant_id',true)) WITH CHECK (tenant_id=current_setting('app.tenant_id',true));
CREATE POLICY tenant_isolation ON decoys USING (tenant_id=current_setting('app.tenant_id',true)) WITH CHECK (tenant_id=current_setting('app.tenant_id',true));
ALTER TABLE integrations ENABLE ROW LEVEL SECURITY;
ALTER TABLE integrations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON integrations USING (tenant_id=current_setting('app.tenant_id',true)) WITH CHECK (tenant_id=current_setting('app.tenant_id',true));
CREATE POLICY tenant_isolation ON detection_configs USING (tenant_id=current_setting('app.tenant_id',true)) WITH CHECK (tenant_id=current_setting('app.tenant_id',true));
CREATE POLICY tenant_isolation ON playbook_runs USING (tenant_id=current_setting('app.tenant_id',true)) WITH CHECK (tenant_id=current_setting('app.tenant_id',true));
CREATE POLICY tenant_isolation ON action_audit USING (tenant_id=current_setting('app.tenant_id',true)) WITH CHECK (tenant_id=current_setting('app.tenant_id',true));
CREATE OR REPLACE FUNCTION auth_lookup(p_email text)
RETURNS TABLE(id uuid, tenant_id text, password_hash text, role text, email text)
LANGUAGE sql SECURITY DEFINER SET search_path=public,pg_temp SET row_security=off
AS $$ SELECT u.id,u.tenant_id,u.password_hash,u.role,u.email FROM users u WHERE lower(u.email)=lower(p_email) LIMIT 1 $$;
CREATE OR REPLACE FUNCTION resolve_integration_key(p_hash text)
RETURNS TABLE(id text, tenant_id text, provider text)
LANGUAGE sql SECURITY DEFINER SET search_path=public,pg_temp SET row_security=off
AS $$ SELECT i.id,i.tenant_id,i.provider FROM integrations i WHERE i.key_hash=p_hash LIMIT 1 $$;
GRANT USAGE ON SCHEMA public TO sentinel_app;
GRANT SELECT,INSERT,UPDATE,DELETE ON tenants,events,alerts,decoys,integrations,detection_configs,playbook_runs TO sentinel_app;
GRANT INSERT ON users TO sentinel_app;
GRANT SELECT,INSERT ON action_audit TO sentinel_app;
GRANT USAGE,SELECT ON SEQUENCE action_audit_id_seq TO sentinel_app;
REVOKE ALL ON FUNCTION auth_lookup(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_lookup(text) TO sentinel_app;
REVOKE ALL ON FUNCTION resolve_integration_key(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION resolve_integration_key(text) TO sentinel_app;
