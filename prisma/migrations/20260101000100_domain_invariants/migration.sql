-- Invariants that belong in the database rather than in application code.
--
-- Everything here is either impossible to express in the Prisma schema language
-- (CHECK constraints, triggers, functions) or deliberately enforced twice, because an
-- invariant that only lives in a service method survives exactly until someone writes
-- a second code path.

-- ---------------------------------------------------------------------------
-- Identity
-- ---------------------------------------------------------------------------

-- Emails are normalised to lower case before insert. Enforcing it here means the UNIQUE
-- index on email is genuinely case-insensitive, so Alice@corp and alice@corp cannot
-- both register.
ALTER TABLE "users"
  ADD CONSTRAINT "users_email_lowercase" CHECK ("email" = lower("email"));

ALTER TABLE "organizations"
  ADD CONSTRAINT "organizations_slug_format" CHECK ("slug" ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$');

ALTER TABLE "sessions"
  ADD CONSTRAINT "sessions_expiry_after_creation" CHECK ("expires_at" > "created_at");

-- ---------------------------------------------------------------------------
-- Incidents
-- ---------------------------------------------------------------------------

ALTER TABLE "incidents"
  ADD CONSTRAINT "incidents_number_positive" CHECK ("number" > 0),
  ADD CONSTRAINT "incidents_version_non_negative" CHECK ("version" >= 0),
  ADD CONSTRAINT "incidents_escalation_level_non_negative" CHECK ("escalation_level" >= 0 AND "escalation_round" >= 0);

-- The lifecycle timestamps are not decoration: MTTA/MTTR are computed from them, so
-- they must agree with the status at all times.
ALTER TABLE "incidents"
  ADD CONSTRAINT "incidents_resolved_matches_status"
    CHECK ((("status" IN ('RESOLVED', 'CLOSED')) AND "resolved_at" IS NOT NULL)
        OR (("status" NOT IN ('RESOLVED', 'CLOSED')) AND "resolved_at" IS NULL)),
  ADD CONSTRAINT "incidents_closed_matches_status"
    CHECK ((("status" = 'CLOSED') AND "closed_at" IS NOT NULL)
        OR (("status" <> 'CLOSED') AND "closed_at" IS NULL)),
  ADD CONSTRAINT "incidents_timestamps_ordered"
    CHECK (("acknowledged_at" IS NULL OR "acknowledged_at" >= "triggered_at")
       AND ("resolved_at" IS NULL OR "resolved_at" >= "triggered_at")
       AND ("closed_at" IS NULL OR "closed_at" >= "resolved_at"));

-- The UNIQUE (organization_id, active_dedup_key) index only gives us "one open incident
-- per fingerprint" if closed incidents actually release their key. This makes that
-- release mandatory instead of merely customary.
ALTER TABLE "incidents"
  ADD CONSTRAINT "incidents_dedup_key_released_when_closed"
    CHECK ("status" NOT IN ('RESOLVED', 'CLOSED') OR "active_dedup_key" IS NULL);

-- ---------------------------------------------------------------------------
-- Escalation
-- ---------------------------------------------------------------------------

ALTER TABLE "escalation_policies"
  ADD CONSTRAINT "escalation_policies_repeat_bounded" CHECK ("repeat_count" BETWEEN 0 AND 10);

ALTER TABLE "escalation_levels"
  ADD CONSTRAINT "escalation_levels_position_positive" CHECK ("position" >= 1),
  -- A 0-minute first level ("page immediately") is legitimate; a 7-day wait is a typo.
  ADD CONSTRAINT "escalation_levels_delay_bounded" CHECK ("delay_minutes" BETWEEN 0 AND 1440);

-- A target is either a team or a user, never both and never neither.
ALTER TABLE "escalation_targets"
  ADD CONSTRAINT "escalation_targets_exactly_one_subject"
    CHECK (("type" = 'TEAM' AND "team_id" IS NOT NULL AND "user_id" IS NULL)
        OR ("type" = 'USER' AND "user_id" IS NOT NULL AND "team_id" IS NULL));

-- ---------------------------------------------------------------------------
-- Runbooks, webhooks, keys
-- ---------------------------------------------------------------------------

ALTER TABLE "runbook_versions"
  ADD CONSTRAINT "runbook_versions_version_positive" CHECK ("version" >= 1),
  ADD CONSTRAINT "runbook_versions_steps_is_array" CHECK (jsonb_typeof("steps") = 'array'),
  ADD CONSTRAINT "runbook_versions_published_has_timestamp"
    CHECK ("status" <> 'PUBLISHED' OR "published_at" IS NOT NULL);

ALTER TABLE "webhooks"
  ADD CONSTRAINT "webhooks_subscribes_to_something" CHECK (array_length("events", 1) >= 1),
  ADD CONSTRAINT "webhooks_failure_count_non_negative" CHECK ("failure_count" >= 0),
  ADD CONSTRAINT "webhooks_url_is_http" CHECK ("url" ~* '^https?://');

ALTER TABLE "webhook_deliveries"
  ADD CONSTRAINT "webhook_deliveries_attempt_non_negative" CHECK ("attempt" >= 0);

ALTER TABLE "api_keys"
  ADD CONSTRAINT "api_keys_has_scopes" CHECK (array_length("scopes", 1) >= 1);

ALTER TABLE "idempotency_keys"
  ADD CONSTRAINT "idempotency_keys_expires_after_creation" CHECK ("expires_at" > "created_at");

-- ---------------------------------------------------------------------------
-- Per-tenant incident numbering
-- ---------------------------------------------------------------------------

-- Incidents are numbered per organization (INC-1, INC-2, ...), which a global SEQUENCE
-- cannot do. The transaction-scoped advisory lock serialises number allocation within
-- one tenant only, so two organizations creating incidents at the same moment never
-- block each other. The lock is released automatically at COMMIT or ROLLBACK.
CREATE OR REPLACE FUNCTION next_incident_number(org uuid) RETURNS integer AS $$
DECLARE
  next_number integer;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('incident_number:' || org::text, 0));
  SELECT COALESCE(MAX("number"), 0) + 1 INTO next_number
    FROM "incidents" WHERE "organization_id" = org;
  RETURN next_number;
END;
$$ LANGUAGE plpgsql;

-- ---------------------------------------------------------------------------
-- Audit log immutability
-- ---------------------------------------------------------------------------

-- The audit trail is worth nothing if the application that writes it can also rewrite
-- it. Rejecting UPDATE and DELETE at the database means an attacker needs database
-- superuser access - not merely a bug in an API handler - to alter history.
CREATE OR REPLACE FUNCTION reject_audit_log_mutation() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs is append-only (attempted %)', TG_OP
    USING ERRCODE = 'insufficient_privilege';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_logs_immutable
  BEFORE UPDATE OR DELETE ON "audit_logs"
  FOR EACH ROW EXECUTE FUNCTION reject_audit_log_mutation();
