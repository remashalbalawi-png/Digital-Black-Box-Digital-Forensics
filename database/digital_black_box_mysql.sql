-- ============================================================
-- Digital Black Box (DBB)
-- Complete MySQL 8.0 Database Schema
-- Version: 1.0
-- Database: digital_black_box
-- Character Set: utf8mb4
-- ============================================================

SET NAMES utf8mb4;
SET time_zone = '+00:00';

CREATE DATABASE IF NOT EXISTS digital_black_box
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_0900_ai_ci;

USE digital_black_box;

-- ============================================================
-- 1) ROLES
-- ============================================================
CREATE TABLE IF NOT EXISTS roles (
    id SMALLINT UNSIGNED NOT NULL AUTO_INCREMENT,
    code VARCHAR(50) NOT NULL,
    name VARCHAR(100) NOT NULL,
    description VARCHAR(500) NULL,
    is_system_role BOOLEAN NOT NULL DEFAULT TRUE,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
        ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_roles_code (code),
    UNIQUE KEY uq_roles_name (name)
) ENGINE=InnoDB;

-- ============================================================
-- 2) PERMISSIONS
-- ============================================================
CREATE TABLE IF NOT EXISTS permissions (
    id SMALLINT UNSIGNED NOT NULL AUTO_INCREMENT,
    code VARCHAR(100) NOT NULL,
    name VARCHAR(150) NOT NULL,
    description VARCHAR(500) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_permissions_code (code)
) ENGINE=InnoDB;

-- ============================================================
-- 3) ROLE_PERMISSIONS
-- ============================================================
CREATE TABLE IF NOT EXISTS role_permissions (
    role_id SMALLINT UNSIGNED NOT NULL,
    permission_id SMALLINT UNSIGNED NOT NULL,
    granted_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (role_id, permission_id),
    KEY idx_role_permissions_permission (permission_id),
    CONSTRAINT fk_role_permissions_role
        FOREIGN KEY (role_id) REFERENCES roles(id)
        ON UPDATE CASCADE ON DELETE CASCADE,
    CONSTRAINT fk_role_permissions_permission
        FOREIGN KEY (permission_id) REFERENCES permissions(id)
        ON UPDATE CASCADE ON DELETE CASCADE
) ENGINE=InnoDB;

-- ============================================================
-- 4) USERS
-- ============================================================
CREATE TABLE IF NOT EXISTS users (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    user_uuid CHAR(36) NOT NULL,
    username VARCHAR(100) NOT NULL,
    email VARCHAR(255) NULL,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(150) NOT NULL,
    role_id SMALLINT UNSIGNED NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    failed_login_attempts SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    locked_until DATETIME(6) NULL,
    last_login_at DATETIME(6) NULL,
    password_changed_at DATETIME(6) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
        ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_users_uuid (user_uuid),
    UNIQUE KEY uq_users_username (username),
    UNIQUE KEY uq_users_email (email),
    KEY idx_users_role (role_id),
    KEY idx_users_active (is_active),
    CONSTRAINT fk_users_role
        FOREIGN KEY (role_id) REFERENCES roles(id)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

-- ============================================================
-- 5) COLLECTORS
-- ============================================================
CREATE TABLE IF NOT EXISTS collectors (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    collector_uuid CHAR(36) NOT NULL,
    name VARCHAR(150) NOT NULL,
    collector_type ENUM(
        'WINDOWS','SYSLOG','API','DATABASE',
        'NETWORK','FIREWALL','CUSTOM'
    ) NOT NULL,
    hostname VARCHAR(255) NULL,
    ip_address VARCHAR(45) NULL,
    version VARCHAR(50) NULL,
    status ENUM(
        'ONLINE','OFFLINE','DEGRADED',
        'DISABLED','UNKNOWN'
    ) NOT NULL DEFAULT 'UNKNOWN',
    authentication_identity VARCHAR(255) NULL,
    certificate_fingerprint VARCHAR(128) NULL,
    last_seen_at DATETIME(6) NULL,
    metadata JSON NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
        ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_collectors_uuid (collector_uuid),
    UNIQUE KEY uq_collectors_name (name),
    KEY idx_collectors_type (collector_type),
    KEY idx_collectors_status (status),
    KEY idx_collectors_last_seen (last_seen_at)
) ENGINE=InnoDB;

-- ============================================================
-- 6) LOG_SOURCES
-- ============================================================
CREATE TABLE IF NOT EXISTS log_sources (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    source_uuid CHAR(36) NOT NULL,
    name VARCHAR(150) NOT NULL,
    source_type ENUM(
        'WINDOWS','LINUX','FIREWALL','DATABASE',
        'APPLICATION','AUTHENTICATION','NETWORK',
        'CLOUD','OTHER'
    ) NOT NULL,
    hostname VARCHAR(255) NULL,
    ip_address VARCHAR(45) NULL,
    operating_system VARCHAR(150) NULL,
    environment VARCHAR(100) NULL,
    description VARCHAR(1000) NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    last_event_at DATETIME(6) NULL,
    metadata JSON NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
        ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_log_sources_uuid (source_uuid),
    UNIQUE KEY uq_log_sources_name (name),
    KEY idx_log_sources_type (source_type),
    KEY idx_log_sources_active (is_active),
    KEY idx_log_sources_ip (ip_address),
    KEY idx_log_sources_last_event (last_event_at)
) ENGINE=InnoDB;

-- ============================================================
-- 7) COLLECTOR_SOURCES
-- ============================================================
CREATE TABLE IF NOT EXISTS collector_sources (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    collector_id BIGINT UNSIGNED NOT NULL,
    source_id BIGINT UNSIGNED NOT NULL,
    is_primary BOOLEAN NOT NULL DEFAULT TRUE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    config JSON NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
        ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_collector_source_pair (collector_id, source_id),
    KEY idx_collector_sources_source (source_id),
    KEY idx_collector_sources_enabled (enabled),
    CONSTRAINT fk_collector_sources_collector
        FOREIGN KEY (collector_id) REFERENCES collectors(id)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT fk_collector_sources_source
        FOREIGN KEY (source_id) REFERENCES log_sources(id)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

-- ============================================================
-- 8) INTEGRITY_STREAMS
-- Each stream owns an independent hash chain.
-- ============================================================
CREATE TABLE IF NOT EXISTS integrity_streams (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    stream_uuid CHAR(36) NOT NULL,
    source_id BIGINT UNSIGNED NOT NULL,
    collector_id BIGINT UNSIGNED NULL,
    name VARCHAR(150) NOT NULL,
    stream_key VARCHAR(255) NOT NULL,
    hash_algorithm VARCHAR(32) NOT NULL DEFAULT 'SHA-256',
    current_sequence BIGINT UNSIGNED NOT NULL DEFAULT 0,
    last_chain_hash CHAR(64) NULL,
    last_checkpoint_hash CHAR(64) NULL,
    status ENUM('ACTIVE','PAUSED','BROKEN','ARCHIVED')
        NOT NULL DEFAULT 'ACTIVE',
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
        ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_integrity_streams_uuid (stream_uuid),
    UNIQUE KEY uq_integrity_streams_key (stream_key),
    KEY idx_integrity_streams_source (source_id),
    KEY idx_integrity_streams_collector (collector_id),
    KEY idx_integrity_streams_status (status),
    CONSTRAINT fk_integrity_streams_source
        FOREIGN KEY (source_id) REFERENCES log_sources(id)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT fk_integrity_streams_collector
        FOREIGN KEY (collector_id) REFERENCES collectors(id)
        ON UPDATE CASCADE ON DELETE SET NULL
) ENGINE=InnoDB;

-- ============================================================
-- 9) SECURITY_EVENTS
-- Main append-only evidence event table.
-- Store event timestamps in UTC.
-- ============================================================
CREATE TABLE IF NOT EXISTS security_events (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    event_uuid CHAR(36) NOT NULL,

    source_id BIGINT UNSIGNED NOT NULL,
    collector_id BIGINT UNSIGNED NOT NULL,
    stream_id BIGINT UNSIGNED NOT NULL,

    event_type VARCHAR(100) NOT NULL,
    category VARCHAR(100) NULL,
    severity ENUM(
        'INFO','LOW','MEDIUM','HIGH','CRITICAL'
    ) NOT NULL DEFAULT 'INFO',
    severity_score SMALLINT UNSIGNED NULL,

    hostname VARCHAR(255) NULL,
    username VARCHAR(255) NULL,

    source_ip VARCHAR(45) NULL,
    source_port SMALLINT UNSIGNED NULL,
    destination_ip VARCHAR(45) NULL,
    destination_port SMALLINT UNSIGNED NULL,

    action VARCHAR(100) NULL,
    process_name VARCHAR(255) NULL,
    process_id BIGINT UNSIGNED NULL,
    session_id VARCHAR(255) NULL,

    original_timestamp DATETIME(6) NULL,
    received_timestamp DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),

    raw_event MEDIUMTEXT NOT NULL,
    normalized_data JSON NULL,

    parser_name VARCHAR(100) NULL,
    parser_version VARCHAR(50) NULL,

    ingestion_status ENUM(
        'RECEIVED','NORMALIZED','STORED','FAILED'
    ) NOT NULL DEFAULT 'STORED',

    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),

    PRIMARY KEY (id),
    UNIQUE KEY uq_security_events_uuid (event_uuid),

    KEY idx_events_received_time (received_timestamp),
    KEY idx_events_original_time (original_timestamp),
    KEY idx_events_source_time (source_id, received_timestamp),
    KEY idx_events_collector_time (collector_id, received_timestamp),
    KEY idx_events_stream_time (stream_id, received_timestamp),
    KEY idx_events_type_time (event_type, received_timestamp),
    KEY idx_events_category_time (category, received_timestamp),
    KEY idx_events_severity_time (severity, received_timestamp),
    KEY idx_events_username_time (username, received_timestamp),
    KEY idx_events_source_ip_time (source_ip, received_timestamp),
    KEY idx_events_destination_ip_time (destination_ip, received_timestamp),
    KEY idx_events_hostname_time (hostname, received_timestamp),

    CONSTRAINT chk_security_events_severity_score
        CHECK (severity_score IS NULL OR severity_score <= 100),

    CONSTRAINT fk_security_events_source
        FOREIGN KEY (source_id) REFERENCES log_sources(id)
        ON UPDATE CASCADE ON DELETE RESTRICT,

    CONSTRAINT fk_security_events_collector
        FOREIGN KEY (collector_id) REFERENCES collectors(id)
        ON UPDATE CASCADE ON DELETE RESTRICT,

    CONSTRAINT fk_security_events_stream
        FOREIGN KEY (stream_id) REFERENCES integrity_streams(id)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

-- ============================================================
-- 10) EVENT_INTEGRITY
-- 1:1 integrity record for every evidence event.
-- Hashes MUST be computed from a canonical representation in the backend.
-- ============================================================
CREATE TABLE IF NOT EXISTS event_integrity (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    event_id BIGINT UNSIGNED NOT NULL,
    stream_id BIGINT UNSIGNED NOT NULL,
    sequence_number BIGINT UNSIGNED NOT NULL,

    hash_algorithm VARCHAR(32) NOT NULL DEFAULT 'SHA-256',
    event_hash CHAR(64) NOT NULL,
    previous_hash CHAR(64) NULL,
    chain_hash CHAR(64) NOT NULL,

    verification_status ENUM(
        'UNVERIFIED','VALID','INVALID','MISSING'
    ) NOT NULL DEFAULT 'UNVERIFIED',

    last_verified_at DATETIME(6) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),

    PRIMARY KEY (id),
    UNIQUE KEY uq_event_integrity_event (event_id),
    UNIQUE KEY uq_event_integrity_stream_sequence (stream_id, sequence_number),
    KEY idx_event_integrity_chain_hash (chain_hash),
    KEY idx_event_integrity_status (verification_status),

    CONSTRAINT fk_event_integrity_event
        FOREIGN KEY (event_id) REFERENCES security_events(id)
        ON UPDATE CASCADE ON DELETE RESTRICT,

    CONSTRAINT fk_event_integrity_stream
        FOREIGN KEY (stream_id) REFERENCES integrity_streams(id)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

-- ============================================================
-- 11) INTEGRITY_CHECKPOINTS
-- Signed, periodic checkpoints for stronger tamper evidence.
-- ============================================================
CREATE TABLE IF NOT EXISTS integrity_checkpoints (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    checkpoint_uuid CHAR(36) NOT NULL,
    stream_id BIGINT UNSIGNED NOT NULL,

    start_sequence BIGINT UNSIGNED NOT NULL,
    end_sequence BIGINT UNSIGNED NOT NULL,

    checkpoint_hash CHAR(64) NOT NULL,
    previous_checkpoint_hash CHAR(64) NULL,

    signature TEXT NULL,
    signature_algorithm VARCHAR(50) NULL,
    signing_key_reference VARCHAR(255) NULL,
    public_key_fingerprint VARCHAR(128) NULL,

    verification_status ENUM(
        'UNVERIFIED','VALID','INVALID'
    ) NOT NULL DEFAULT 'UNVERIFIED',

    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    verified_at DATETIME(6) NULL,
    anchored_at DATETIME(6) NULL,
    anchor_reference VARCHAR(500) NULL,
    metadata JSON NULL,

    PRIMARY KEY (id),
    UNIQUE KEY uq_integrity_checkpoints_uuid (checkpoint_uuid),
    UNIQUE KEY uq_integrity_checkpoints_stream_end (stream_id, end_sequence),
    KEY idx_integrity_checkpoints_stream_created (stream_id, created_at),
    KEY idx_integrity_checkpoints_status (verification_status),

    CONSTRAINT chk_integrity_checkpoint_range
        CHECK (end_sequence >= start_sequence),

    CONSTRAINT fk_integrity_checkpoints_stream
        FOREIGN KEY (stream_id) REFERENCES integrity_streams(id)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

-- ============================================================
-- 12) COLLECTOR_HEARTBEATS
-- ============================================================
CREATE TABLE IF NOT EXISTS collector_heartbeats (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    collector_id BIGINT UNSIGNED NOT NULL,
    heartbeat_time DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),

    status ENUM(
        'ONLINE','DEGRADED','OFFLINE','UNKNOWN'
    ) NOT NULL DEFAULT 'ONLINE',

    events_per_minute INT UNSIGNED NULL,
    queue_size INT UNSIGNED NULL,

    cpu_usage DECIMAL(5,2) NULL,
    memory_usage DECIMAL(5,2) NULL,
    disk_usage DECIMAL(5,2) NULL,

    details JSON NULL,

    PRIMARY KEY (id),
    KEY idx_heartbeats_collector_time (collector_id, heartbeat_time),
    KEY idx_heartbeats_status_time (status, heartbeat_time),

    CONSTRAINT chk_heartbeat_cpu
        CHECK (cpu_usage IS NULL OR (cpu_usage >= 0 AND cpu_usage <= 100)),
    CONSTRAINT chk_heartbeat_memory
        CHECK (memory_usage IS NULL OR (memory_usage >= 0 AND memory_usage <= 100)),
    CONSTRAINT chk_heartbeat_disk
        CHECK (disk_usage IS NULL OR (disk_usage >= 0 AND disk_usage <= 100)),

    CONSTRAINT fk_collector_heartbeats_collector
        FOREIGN KEY (collector_id) REFERENCES collectors(id)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

-- ============================================================
-- 13) INVESTIGATION_CASES
-- ============================================================
CREATE TABLE IF NOT EXISTS investigation_cases (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    case_uuid CHAR(36) NOT NULL,
    case_number VARCHAR(50) NOT NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT NULL,

    status ENUM(
        'OPEN','IN_PROGRESS','UNDER_REVIEW',
        'CLOSED','ARCHIVED'
    ) NOT NULL DEFAULT 'OPEN',

    priority ENUM(
        'LOW','MEDIUM','HIGH','CRITICAL'
    ) NOT NULL DEFAULT 'MEDIUM',

    created_by BIGINT UNSIGNED NOT NULL,
    assigned_to BIGINT UNSIGNED NULL,

    opened_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    closed_at DATETIME(6) NULL,

    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
        ON UPDATE CURRENT_TIMESTAMP(6),

    PRIMARY KEY (id),
    UNIQUE KEY uq_cases_uuid (case_uuid),
    UNIQUE KEY uq_cases_number (case_number),
    KEY idx_cases_status_priority (status, priority),
    KEY idx_cases_created_by (created_by),
    KEY idx_cases_assigned_to (assigned_to),
    KEY idx_cases_opened_at (opened_at),

    CONSTRAINT fk_cases_created_by
        FOREIGN KEY (created_by) REFERENCES users(id)
        ON UPDATE CASCADE ON DELETE RESTRICT,

    CONSTRAINT fk_cases_assigned_to
        FOREIGN KEY (assigned_to) REFERENCES users(id)
        ON UPDATE CASCADE ON DELETE SET NULL
) ENGINE=InnoDB;

-- ============================================================
-- 14) CASE_EVENTS
-- Many-to-many relation: cases <-> events
-- ============================================================
CREATE TABLE IF NOT EXISTS case_events (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    case_id BIGINT UNSIGNED NOT NULL,
    event_id BIGINT UNSIGNED NOT NULL,
    added_by BIGINT UNSIGNED NOT NULL,

    relevance ENUM(
        'LOW','MEDIUM','HIGH','CRITICAL'
    ) NOT NULL DEFAULT 'MEDIUM',

    notes TEXT NULL,
    added_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),

    PRIMARY KEY (id),
    UNIQUE KEY uq_case_events_pair (case_id, event_id),
    KEY idx_case_events_event (event_id),
    KEY idx_case_events_added_by (added_by),
    KEY idx_case_events_relevance (relevance),

    CONSTRAINT fk_case_events_case
        FOREIGN KEY (case_id) REFERENCES investigation_cases(id)
        ON UPDATE CASCADE ON DELETE RESTRICT,

    CONSTRAINT fk_case_events_event
        FOREIGN KEY (event_id) REFERENCES security_events(id)
        ON UPDATE CASCADE ON DELETE RESTRICT,

    CONSTRAINT fk_case_events_added_by
        FOREIGN KEY (added_by) REFERENCES users(id)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

-- ============================================================
-- 15) CASE_NOTES
-- ============================================================
CREATE TABLE IF NOT EXISTS case_notes (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    case_id BIGINT UNSIGNED NOT NULL,
    user_id BIGINT UNSIGNED NOT NULL,

    note_type ENUM(
        'GENERAL','FINDING','HYPOTHESIS',
        'IOC','CONCLUSION'
    ) NOT NULL DEFAULT 'GENERAL',

    content TEXT NOT NULL,
    is_pinned BOOLEAN NOT NULL DEFAULT FALSE,

    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
        ON UPDATE CURRENT_TIMESTAMP(6),

    PRIMARY KEY (id),
    KEY idx_case_notes_case_created (case_id, created_at),
    KEY idx_case_notes_user (user_id),
    KEY idx_case_notes_type (note_type),

    CONSTRAINT fk_case_notes_case
        FOREIGN KEY (case_id) REFERENCES investigation_cases(id)
        ON UPDATE CASCADE ON DELETE RESTRICT,

    CONSTRAINT fk_case_notes_user
        FOREIGN KEY (user_id) REFERENCES users(id)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

-- ============================================================
-- 16) EVIDENCE_EXPORTS
-- ============================================================
CREATE TABLE IF NOT EXISTS evidence_exports (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    export_uuid CHAR(36) NOT NULL,
    case_id BIGINT UNSIGNED NOT NULL,
    created_by BIGINT UNSIGNED NOT NULL,

    export_format ENUM(
        'JSON','CSV','PDF','ZIP'
    ) NOT NULL,

    status ENUM(
        'PENDING','GENERATING','COMPLETED','FAILED'
    ) NOT NULL DEFAULT 'PENDING',

    file_name VARCHAR(255) NULL,
    storage_reference VARCHAR(1000) NULL,

    package_hash CHAR(64) NULL,
    hash_algorithm VARCHAR(32) NOT NULL DEFAULT 'SHA-256',

    event_count INT UNSIGNED NOT NULL DEFAULT 0,

    requested_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    completed_at DATETIME(6) NULL,

    metadata JSON NULL,

    PRIMARY KEY (id),
    UNIQUE KEY uq_evidence_exports_uuid (export_uuid),
    KEY idx_evidence_exports_case (case_id),
    KEY idx_evidence_exports_created_by (created_by),
    KEY idx_evidence_exports_status (status),
    KEY idx_evidence_exports_requested (requested_at),

    CONSTRAINT fk_evidence_exports_case
        FOREIGN KEY (case_id) REFERENCES investigation_cases(id)
        ON UPDATE CASCADE ON DELETE RESTRICT,

    CONSTRAINT fk_evidence_exports_created_by
        FOREIGN KEY (created_by) REFERENCES users(id)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

-- ============================================================
-- 17) EVIDENCE_EXPORT_ITEMS
-- Exact events included in each evidence package.
-- ============================================================
CREATE TABLE IF NOT EXISTS evidence_export_items (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    export_id BIGINT UNSIGNED NOT NULL,
    event_id BIGINT UNSIGNED NOT NULL,

    item_order INT UNSIGNED NOT NULL,
    event_hash_at_export CHAR(64) NOT NULL,
    included_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),

    PRIMARY KEY (id),
    UNIQUE KEY uq_evidence_export_items_pair (export_id, event_id),
    UNIQUE KEY uq_evidence_export_items_order (export_id, item_order),
    KEY idx_evidence_export_items_event (event_id),

    CONSTRAINT fk_evidence_export_items_export
        FOREIGN KEY (export_id) REFERENCES evidence_exports(id)
        ON UPDATE CASCADE ON DELETE RESTRICT,

    CONSTRAINT fk_evidence_export_items_event
        FOREIGN KEY (event_id) REFERENCES security_events(id)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

-- ============================================================
-- 18) CHAIN_OF_CUSTODY
-- Forensic chain-of-custody trail.
-- This trail can itself be hash chained.
-- ============================================================
CREATE TABLE IF NOT EXISTS chain_of_custody (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,

    case_id BIGINT UNSIGNED NULL,
    event_id BIGINT UNSIGNED NULL,
    export_id BIGINT UNSIGNED NULL,

    action_type ENUM(
        'VIEWED','ADDED_TO_CASE','REMOVED_FROM_CASE',
        'VERIFIED','EXPORTED','DOWNLOADED',
        'TRANSFERRED','ARCHIVED','OTHER'
    ) NOT NULL,

    performed_by BIGINT UNSIGNED NOT NULL,
    action_timestamp DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),

    reason VARCHAR(1000) NULL,
    details JSON NULL,

    evidence_hash CHAR(64) NULL,
    previous_record_hash CHAR(64) NULL,
    record_hash CHAR(64) NULL,

    PRIMARY KEY (id),
    KEY idx_custody_case_time (case_id, action_timestamp),
    KEY idx_custody_event_time (event_id, action_timestamp),
    KEY idx_custody_export_time (export_id, action_timestamp),
    KEY idx_custody_user_time (performed_by, action_timestamp),
    KEY idx_custody_record_hash (record_hash),

    CONSTRAINT chk_custody_target
        CHECK (
            case_id IS NOT NULL
            OR event_id IS NOT NULL
            OR export_id IS NOT NULL
        ),

    CONSTRAINT fk_custody_case
        FOREIGN KEY (case_id) REFERENCES investigation_cases(id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,

    CONSTRAINT fk_custody_event
        FOREIGN KEY (event_id) REFERENCES security_events(id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,

    CONSTRAINT fk_custody_export
        FOREIGN KEY (export_id) REFERENCES evidence_exports(id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,

    CONSTRAINT fk_custody_user
        FOREIGN KEY (performed_by) REFERENCES users(id)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

-- ============================================================
-- 19) AUDIT_LOGS
-- Tracks actions performed inside Digital Black Box itself.
-- Can also be hash chained by the backend.
-- ============================================================
CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    audit_uuid CHAR(36) NOT NULL,

    user_id BIGINT UNSIGNED NULL,

    action VARCHAR(150) NOT NULL,
    resource_type VARCHAR(100) NULL,
    resource_id VARCHAR(255) NULL,

    ip_address VARCHAR(45) NULL,
    user_agent VARCHAR(1000) NULL,
    details JSON NULL,

    previous_hash CHAR(64) NULL,
    record_hash CHAR(64) NULL,

    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),

    PRIMARY KEY (id),
    UNIQUE KEY uq_audit_logs_uuid (audit_uuid),
    KEY idx_audit_logs_user_time (user_id, created_at),
    KEY idx_audit_logs_action_time (action, created_at),
    KEY idx_audit_logs_resource (resource_type, resource_id),
    KEY idx_audit_logs_record_hash (record_hash),

    CONSTRAINT fk_audit_logs_user
        FOREIGN KEY (user_id) REFERENCES users(id)
        ON UPDATE CASCADE ON DELETE SET NULL
) ENGINE=InnoDB;

-- ============================================================
-- 20) RETENTION_POLICIES
-- ============================================================
CREATE TABLE IF NOT EXISTS retention_policies (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    name VARCHAR(150) NOT NULL,

    source_type ENUM(
        'WINDOWS','LINUX','FIREWALL','DATABASE',
        'APPLICATION','AUTHENTICATION','NETWORK',
        'CLOUD','OTHER'
    ) NULL,

    event_category VARCHAR(100) NULL,

    retention_days INT UNSIGNED NOT NULL,
    archive_before_delete BOOLEAN NOT NULL DEFAULT TRUE,
    immutable_archive_days INT UNSIGNED NULL,

    priority SMALLINT UNSIGNED NOT NULL DEFAULT 100,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    created_by BIGINT UNSIGNED NULL,

    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
        ON UPDATE CURRENT_TIMESTAMP(6),

    PRIMARY KEY (id),
    UNIQUE KEY uq_retention_policies_name (name),
    KEY idx_retention_policies_match
        (is_active, source_type, event_category, priority),

    CONSTRAINT chk_retention_days
        CHECK (retention_days >= 1),

    CONSTRAINT chk_immutable_archive_days
        CHECK (
            immutable_archive_days IS NULL
            OR immutable_archive_days >= retention_days
        ),

    CONSTRAINT fk_retention_policies_created_by
        FOREIGN KEY (created_by) REFERENCES users(id)
        ON UPDATE CASCADE ON DELETE SET NULL
) ENGINE=InnoDB;

-- ============================================================
-- DEFAULT ROLES
-- ============================================================
INSERT IGNORE INTO roles (code, name, description, is_system_role) VALUES
('ADMIN', 'Administrator', 'Full platform administration.', TRUE),
('SOC_ANALYST', 'SOC Analyst', 'Security monitoring and first-level investigation.', TRUE),
('DFIR_INVESTIGATOR', 'DFIR Investigator', 'Digital forensics and incident response investigator.', TRUE),
('AUDITOR', 'Auditor', 'Read-only audit and evidence integrity review.', TRUE),
('READ_ONLY', 'Read Only', 'Basic read-only access.', TRUE);

-- ============================================================
-- DEFAULT PERMISSIONS
-- ============================================================
INSERT IGNORE INTO permissions (code, name, description) VALUES
('dashboard.view', 'View Dashboard', 'View platform dashboard and summaries.'),
('events.view', 'View Events', 'View security events.'),
('events.search', 'Search Events', 'Search and filter security events.'),
('integrity.verify', 'Verify Integrity', 'Run integrity verification.'),
('cases.view', 'View Cases', 'View investigation cases.'),
('cases.create', 'Create Cases', 'Create investigation cases.'),
('cases.update', 'Update Cases', 'Update investigation cases.'),
('evidence.export', 'Export Evidence', 'Create forensic evidence exports.'),
('collectors.view', 'View Collectors', 'View collectors and health status.'),
('collectors.manage', 'Manage Collectors', 'Create and configure collectors.'),
('sources.manage', 'Manage Log Sources', 'Create and configure log sources.'),
('users.manage', 'Manage Users', 'Create and manage users.'),
('roles.manage', 'Manage Roles', 'Manage roles and permissions.'),
('audit.view', 'View Audit Logs', 'View platform audit trail.'),
('retention.manage', 'Manage Retention', 'Manage evidence retention policies.'),
('system.health', 'View System Health', 'View system and collector health.');

-- ADMIN gets every permission
INSERT IGNORE INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
CROSS JOIN permissions p
WHERE r.code = 'ADMIN';

-- SOC Analyst
INSERT IGNORE INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
JOIN permissions p ON p.code IN (
    'dashboard.view',
    'events.view',
    'events.search',
    'cases.view',
    'cases.create',
    'cases.update',
    'collectors.view',
    'system.health'
)
WHERE r.code = 'SOC_ANALYST';

-- DFIR Investigator
INSERT IGNORE INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
JOIN permissions p ON p.code IN (
    'dashboard.view',
    'events.view',
    'events.search',
    'integrity.verify',
    'cases.view',
    'cases.create',
    'cases.update',
    'evidence.export',
    'audit.view'
)
WHERE r.code = 'DFIR_INVESTIGATOR';

-- Auditor
INSERT IGNORE INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
JOIN permissions p ON p.code IN (
    'dashboard.view',
    'events.view',
    'integrity.verify',
    'cases.view',
    'audit.view'
)
WHERE r.code = 'AUDITOR';

-- Read Only
INSERT IGNORE INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
JOIN permissions p ON p.code IN (
    'dashboard.view',
    'events.view',
    'cases.view'
)
WHERE r.code = 'READ_ONLY';

-- ============================================================
-- OPTIONAL DEFAULT RETENTION POLICIES
-- No user is required because created_by is nullable.
-- ============================================================
INSERT IGNORE INTO retention_policies
(name, source_type, event_category, retention_days,
 archive_before_delete, immutable_archive_days, priority, is_active)
VALUES
('Windows Security Logs - 365 Days', 'WINDOWS', 'AUTHENTICATION', 365, TRUE, 730, 10, TRUE),
('Firewall Logs - 180 Days', 'FIREWALL', NULL, 180, TRUE, 365, 20, TRUE),
('Default Events - 365 Days', NULL, NULL, 365, TRUE, 730, 100, TRUE);

-- ============================================================
-- USEFUL VIEWS
-- ============================================================

CREATE OR REPLACE VIEW v_event_overview AS
SELECT
    e.id,
    e.event_uuid,
    e.event_type,
    e.category,
    e.severity,
    e.hostname,
    e.username,
    e.source_ip,
    e.destination_ip,
    e.original_timestamp,
    e.received_timestamp,
    s.name AS source_name,
    s.source_type,
    c.name AS collector_name,
    st.name AS integrity_stream_name,
    ei.sequence_number,
    ei.event_hash,
    ei.chain_hash,
    ei.verification_status
FROM security_events e
JOIN log_sources s ON s.id = e.source_id
JOIN collectors c ON c.id = e.collector_id
JOIN integrity_streams st ON st.id = e.stream_id
LEFT JOIN event_integrity ei ON ei.event_id = e.id;

CREATE OR REPLACE VIEW v_case_summary AS
SELECT
    c.id,
    c.case_uuid,
    c.case_number,
    c.title,
    c.status,
    c.priority,
    c.opened_at,
    c.closed_at,
    creator.username AS created_by_username,
    assignee.username AS assigned_to_username,
    COUNT(DISTINCT ce.id) AS event_count,
    COUNT(DISTINCT cn.id) AS note_count,
    COUNT(DISTINCT ex.id) AS export_count
FROM investigation_cases c
JOIN users creator ON creator.id = c.created_by
LEFT JOIN users assignee ON assignee.id = c.assigned_to
LEFT JOIN case_events ce ON ce.case_id = c.id
LEFT JOIN case_notes cn ON cn.case_id = c.id
LEFT JOIN evidence_exports ex ON ex.case_id = c.id
GROUP BY
    c.id, c.case_uuid, c.case_number, c.title,
    c.status, c.priority, c.opened_at, c.closed_at,
    creator.username, assignee.username;

CREATE OR REPLACE VIEW v_integrity_stream_status AS
SELECT
    st.id,
    st.stream_uuid,
    st.name AS stream_name,
    st.status AS stream_status,
    s.name AS source_name,
    s.source_type,
    st.current_sequence,
    st.last_chain_hash,
    st.last_checkpoint_hash,
    COALESCE(SUM(ei.verification_status = 'VALID'), 0) AS valid_records,
    COALESCE(SUM(ei.verification_status = 'INVALID'), 0) AS invalid_records,
    COALESCE(SUM(ei.verification_status = 'UNVERIFIED'), 0) AS unverified_records,
    MAX(ei.last_verified_at) AS last_verified_at
FROM integrity_streams st
JOIN log_sources s ON s.id = st.source_id
LEFT JOIN event_integrity ei ON ei.stream_id = st.id
GROUP BY
    st.id, st.stream_uuid, st.name, st.status,
    s.name, s.source_type,
    st.current_sequence, st.last_chain_hash,
    st.last_checkpoint_hash;

CREATE OR REPLACE VIEW v_collector_health AS
SELECT
    c.id,
    c.collector_uuid,
    c.name,
    c.collector_type,
    c.status,
    c.hostname,
    c.ip_address,
    c.version,
    c.last_seen_at,
    (
        SELECT ch.heartbeat_time
        FROM collector_heartbeats ch
        WHERE ch.collector_id = c.id
        ORDER BY ch.heartbeat_time DESC
        LIMIT 1
    ) AS last_heartbeat_at,
    (
        SELECT ch.events_per_minute
        FROM collector_heartbeats ch
        WHERE ch.collector_id = c.id
        ORDER BY ch.heartbeat_time DESC
        LIMIT 1
    ) AS last_events_per_minute,
    (
        SELECT ch.queue_size
        FROM collector_heartbeats ch
        WHERE ch.collector_id = c.id
        ORDER BY ch.heartbeat_time DESC
        LIMIT 1
    ) AS last_queue_size
FROM collectors c;

-- ============================================================
-- DATABASE COMPLETION MARKER
-- ============================================================
SELECT
    'Digital Black Box database schema imported successfully.' AS message,
    DATABASE() AS database_name,
    UTC_TIMESTAMP(6) AS imported_at;
