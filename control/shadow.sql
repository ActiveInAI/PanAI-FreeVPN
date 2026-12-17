BEGIN;
CREATE TABLE IF NOT EXISTS public.traffic_daily (
    day date PRIMARY KEY,
    up_bytes bigint NOT NULL CHECK (up_bytes >= 0),
    down_bytes bigint NOT NULL CHECK (down_bytes >= 0),
    sampled_at timestamptz NOT NULL
);
REVOKE ALL ON public.traffic_daily FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON public.traffic_daily TO panai_shadow;
COMMIT;
