CREATE TABLE consent_event (
    subject_ref      TEXT        NOT NULL,
    seq              BIGINT      NOT NULL,
    purpose_id       TEXT        NOT NULL,
    purpose_version  TEXT        NOT NULL,
    event_type       TEXT        NOT NULL CHECK (event_type IN ('GRANTED','WITHDRAWN','RENEWED','EXPIRED')),
    notice_version   TEXT        NOT NULL,
    notice_language  TEXT        NOT NULL,
    channel          TEXT        NOT NULL,
    ui_surface       TEXT        NOT NULL,
    artefact_ref     TEXT        NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    prev_hash        TEXT        NOT NULL,
    event_hash       TEXT        NOT NULL,
    PRIMARY KEY (subject_ref, seq)
);

CREATE INDEX consent_event_purpose_time ON consent_event (purpose_id, created_at);

CREATE OR REPLACE FUNCTION consent_event_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'consent_event is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER consent_event_no_update_delete
    BEFORE UPDATE OR DELETE ON consent_event
    FOR EACH ROW EXECUTE FUNCTION consent_event_immutable();

CREATE TRIGGER consent_event_no_truncate
    BEFORE TRUNCATE ON consent_event
    FOR EACH STATEMENT EXECUTE FUNCTION consent_event_immutable();

REVOKE ALL ON consent_event FROM PUBLIC;
-- GRANT INSERT, SELECT ON consent_event TO consent_app_role;  -- run with your role name
