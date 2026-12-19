-- Digital Black Box - operational/test data reset
-- Keeps ADMIN users, roles, permissions, role_permissions and retention policies.
-- Review and back up the database before running this script.

SET @OLD_FOREIGN_KEY_CHECKS = @@FOREIGN_KEY_CHECKS;
SET FOREIGN_KEY_CHECKS = 0;

DELETE FROM chain_of_custody;
DELETE FROM evidence_export_items;
DELETE FROM evidence_exports;
DELETE FROM case_notes;
DELETE FROM case_events;
DELETE FROM investigation_cases;

DELETE FROM integrity_checkpoints;
DELETE FROM event_integrity;
DELETE FROM security_events;
DELETE FROM collector_heartbeats;
DELETE FROM collector_sources;
DELETE FROM integrity_streams;
DELETE FROM log_sources;
DELETE FROM collectors;
DELETE FROM audit_logs;

SET FOREIGN_KEY_CHECKS = @OLD_FOREIGN_KEY_CHECKS;

-- Preserve every administrator account. With FK checks enabled again, any
-- retention policy created by a removed non-admin user follows its ON DELETE
-- SET NULL rule instead of becoming a dangling reference.
DELETE u
FROM users u
LEFT JOIN roles r ON r.id = u.role_id
WHERE COALESCE(r.code, '') <> 'ADMIN';
