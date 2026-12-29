-- Phase 1 monitoring: persisted alert state (open/acknowledged/resolved) with
-- notification de-duplication and the last alert-evaluation heartbeat. Additive
-- by design; payloads contain only aggregate counts/status, never PII/secrets.

CREATE TABLE IF NOT EXISTS monitoring_alert_state (
    rule_key TEXT PRIMARY KEY,
    severity TEXT NOT NULL CHECK (severity IN ('critical', 'warning')),
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'acknowledged', 'resolved')),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    first_detected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_detected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_notified_at TIMESTAMPTZ,
    acknowledged_at TIMESTAMPTZ,
    acknowledged_by UUID REFERENCES admin_users(id) ON DELETE SET NULL,
    resolved_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS monitoring_alert_state_status_idx
    ON monitoring_alert_state (status, severity, last_detected_at DESC);

CREATE TABLE IF NOT EXISTS monitoring_evaluation (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    last_started_at TIMESTAMPTZ NOT NULL,
    last_finished_at TIMESTAMPTZ,
    last_status TEXT NOT NULL DEFAULT 'ok' CHECK (last_status IN ('ok', 'error')),
    alerts_open INTEGER NOT NULL DEFAULT 0,
    notifications_sent INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Global monitoring queries scan across users within bounded windows.
CREATE INDEX IF NOT EXISTS usage_records_created_idx
    ON usage_records (created_at DESC);
CREATE INDEX IF NOT EXISTS purchases_paid_at_idx
    ON purchases (paid_at DESC) WHERE paid_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS credit_holds_status_expires_idx
    ON credit_holds (status, expires_at);
