-- Digital Black Box - clean event telemetry while keeping devices/connectors/sources.
-- Intended for controlled testing after an Agent update.
-- Keeps users, roles, devices, connector credentials, source links and stream identities.
-- Take a database backup first and stop endpoint collectors while this runs.

SET @OLD_FOREIGN_KEY_CHECKS = @@FOREIGN_KEY_CHECKS;
SET FOREIGN_KEY_CHECKS = 0;

-- Remove references to event rows before deleting the preserved telemetry.
DELETE FROM evidence_export_items;
DELETE FROM case_events;

DELETE FROM integrity_checkpoints;
DELETE FROM event_integrity;
DELETE FROM security_events;
DELETE FROM collector_heartbeats;

-- Re-initialize each existing source stream without changing its UUID/identity.
UPDATE integrity_streams
SET current_sequence = 0,
    last_chain_hash = NULL,
    last_checkpoint_hash = NULL,
    status = 'ACTIVE';

UPDATE log_sources
SET last_event_at = NULL;

UPDATE collectors
SET last_seen_at = NULL,
    status = CASE WHEN status = 'DISABLED' THEN 'DISABLED' ELSE 'UNKNOWN' END;

SET FOREIGN_KEY_CHECKS = @OLD_FOREIGN_KEY_CHECKS;
