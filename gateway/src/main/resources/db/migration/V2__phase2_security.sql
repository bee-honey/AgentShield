-- Phase 2: taint tracking, captured tool results, security incidents, approval guards.
-- See docs/DESIGN.md D5 (taint), D8 (approvals), D10 (analyst).

-- ---------------------------------------------------------------------------
-- Tool results from tools flagged `untrusted_output` are kept (bounded) so the
-- Security Analyst can inspect what an agent actually read. Append-only.
-- ---------------------------------------------------------------------------
CREATE TABLE tool_result_capture (
    audit_seq      bigint      PRIMARY KEY REFERENCES audit_event (seq),
    tool_name      text        NOT NULL,
    content        text        NOT NULL,
    content_digest text        NOT NULL,   -- sha256 of the full, untruncated result
    truncated      boolean     NOT NULL DEFAULT false,
    captured_at    timestamptz NOT NULL DEFAULT now()
);

-- A session is tainted once a tool with untrusted output returned to it (D5).
CREATE TABLE session_taint (
    session_key      text        NOT NULL,
    agent_id         text        NOT NULL,
    source_tool      text        NOT NULL,
    source_audit_seq bigint      NOT NULL,
    tainted_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (session_key, source_audit_seq)
);
CREATE INDEX session_taint_session_idx ON session_taint (session_key);

-- Incident reports written by the Security Analyst (propose-only: a report changes nothing).
CREATE TABLE security_incident (
    id               uuid        PRIMARY KEY,
    created_by       text        NOT NULL,
    trigger_event_id uuid,
    severity         text        NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    summary          text        NOT NULL,
    report           jsonb       NOT NULL,   -- evidence, suspected source, recommended actions
    status           text        NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'RESOLVED')),
    created_at       timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- Approval requests may only be created PENDING, never change what they
-- authorize, move only along PENDING -> APPROVED|REJECTED|EXPIRED and
-- APPROVED -> EXECUTED, and cannot be decided by their requester (D8).
-- Defense in depth: this holds even if gateway code had a bug.
-- ---------------------------------------------------------------------------
CREATE FUNCTION guard_approval_request() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'PENDING' THEN
            RAISE EXCEPTION 'approval_request must be created PENDING, not %', NEW.status;
        END IF;
        RETURN NEW;
    END IF;

    IF NEW.id <> OLD.id OR NEW.action <> OLD.action OR NEW.target <> OLD.target
       OR NEW.parameters <> OLD.parameters OR NEW.parameters_hash <> OLD.parameters_hash
       OR NEW.action_hash <> OLD.action_hash OR NEW.requested_by <> OLD.requested_by
       OR NEW.requester_kind <> OLD.requester_kind THEN
        RAISE EXCEPTION 'approval_request content is immutable once created';
    END IF;

    IF NEW.status <> OLD.status THEN
        IF NOT ((OLD.status = 'PENDING' AND NEW.status IN ('APPROVED', 'REJECTED', 'EXPIRED'))
                OR (OLD.status = 'APPROVED' AND NEW.status = 'EXECUTED')) THEN
            RAISE EXCEPTION 'illegal approval transition % -> %', OLD.status, NEW.status;
        END IF;
        IF NEW.status IN ('APPROVED', 'REJECTED')
           AND (NEW.decided_by IS NULL OR NEW.decided_by = OLD.requested_by) THEN
            RAISE EXCEPTION 'approval must be decided by someone other than the requester';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER approval_request_guard
    BEFORE INSERT OR UPDATE ON approval_request
    FOR EACH ROW EXECUTE FUNCTION guard_approval_request();

CREATE TRIGGER approval_request_no_delete
    BEFORE DELETE ON approval_request
    FOR EACH ROW EXECUTE FUNCTION forbid_audit_mutation();

GRANT SELECT, INSERT ON tool_result_capture TO ${appRole};
GRANT SELECT, INSERT ON session_taint       TO ${appRole};
GRANT SELECT, INSERT ON security_incident   TO ${appRole};
