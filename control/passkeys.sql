BEGIN;
CREATE TABLE IF NOT EXISTS public.panel_passkeys (
 credential_id bytea PRIMARY KEY,
 handle bytea NOT NULL UNIQUE CHECK (octet_length(handle)=32),
 credential jsonb NOT NULL,
 sealed bytea NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON public.panel_passkeys FROM PUBLIC;
GRANT SELECT,INSERT,DELETE,UPDATE(credential) ON public.panel_passkeys TO panai_shadow;
COMMIT;
