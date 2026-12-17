BEGIN;
CREATE TABLE IF NOT EXISTS public.path_quality (
 id int PRIMARY KEY CHECK (id=1),
 report jsonb NOT NULL CHECK (jsonb_typeof(report->'rows')='array' AND jsonb_array_length(report->'rows')=6 AND octet_length(report::text)<=65536)
);
REVOKE ALL ON public.path_quality FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE ON public.path_quality TO panai_shadow;
COMMIT;
