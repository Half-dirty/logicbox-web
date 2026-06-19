BEGIN;

CREATE TABLE IF NOT EXISTS roles (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    permissions JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    role_id BIGINT NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    full_name TEXT NOT NULL,
    login TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS exploitation_objects (
    id BIGSERIAL PRIMARY KEY,
    parent_id BIGINT REFERENCES exploitation_objects(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    type TEXT NOT NULL,
    location TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS user_object_access (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    object_id BIGINT NOT NULL REFERENCES exploitation_objects(id) ON DELETE CASCADE,
    access_level TEXT NOT NULL DEFAULT 'read',
    granted_by_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ,
    UNIQUE(user_id, object_id)
);

CREATE TABLE IF NOT EXISTS sync_clients (
    id BIGSERIAL PRIMARY KEY,
    object_id BIGINT REFERENCES exploitation_objects(id) ON DELETE SET NULL,
    archived_from_object_id BIGINT REFERENCES exploitation_objects(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    api_token_hash TEXT NOT NULL,
    responsible_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS sync_sessions (
    id BIGSERIAL PRIMARY KEY,
    sync_client_id BIGINT REFERENCES sync_clients(id) ON DELETE SET NULL,
    object_id BIGINT NOT NULL REFERENCES exploitation_objects(id) ON DELETE CASCADE,
    started_by_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    status TEXT NOT NULL DEFAULT 'created',
    source_ip INET,
    controllers_count INTEGER NOT NULL DEFAULT 0,
    configurations_count INTEGER NOT NULL DEFAULT 0,
    diagnostics_count INTEGER NOT NULL DEFAULT 0,
    files_count INTEGER NOT NULL DEFAULT 0,
    error_message TEXT NOT NULL DEFAULT '',
    raw_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS controllers (
    id BIGSERIAL PRIMARY KEY,
    object_id BIGINT REFERENCES exploitation_objects(id) ON DELETE SET NULL,
    archived_from_object_id BIGINT REFERENCES exploitation_objects(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    ip_address INET,
    mac_address MACADDR,
    model TEXT NOT NULL DEFAULT '',
    serial_number TEXT NOT NULL DEFAULT '',
    firmware_version TEXT NOT NULL DEFAULT '',
    inventory_number TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    archived_at TIMESTAMPTZ,
    is_deleted BOOLEAN NOT NULL DEFAULT false,
    deleted_at TIMESTAMPTZ,
    description TEXT NOT NULL DEFAULT '',
    created_by_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS configurations (
    id BIGSERIAL PRIMARY KEY,
    controller_id BIGINT NOT NULL REFERENCES controllers(id) ON DELETE CASCADE,
    sync_session_id BIGINT REFERENCES sync_sessions(id) ON DELETE SET NULL,
    uploaded_by_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
    version_label TEXT NOT NULL,
    captured_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    source TEXT NOT NULL DEFAULT 'manual',
    is_current BOOLEAN NOT NULL DEFAULT false,
    is_verified BOOLEAN NOT NULL DEFAULT false,
    verified_by_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
    verified_at TIMESTAMPTZ,
    checksum TEXT NOT NULL DEFAULT '',
    comment TEXT NOT NULL DEFAULT '',
    is_deleted BOOLEAN NOT NULL DEFAULT false,
    deleted_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS diagnostic_records (
    id BIGSERIAL PRIMARY KEY,
    controller_id BIGINT NOT NULL REFERENCES controllers(id) ON DELETE CASCADE,
    sync_session_id BIGINT REFERENCES sync_sessions(id) ON DELETE SET NULL,
    happened_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    level TEXT NOT NULL DEFAULT 'info',
    event_type TEXT NOT NULL DEFAULT '',
    code TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL,
    raw_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_deleted BOOLEAN NOT NULL DEFAULT false,
    deleted_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS attachments (
    id BIGSERIAL PRIMARY KEY,
    controller_id BIGINT REFERENCES controllers(id) ON DELETE CASCADE,
    configuration_id BIGINT REFERENCES configurations(id) ON DELETE CASCADE,
    diagnostic_record_id BIGINT REFERENCES diagnostic_records(id) ON DELETE CASCADE,
    sync_session_id BIGINT REFERENCES sync_sessions(id) ON DELETE CASCADE,
    uploaded_by_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
    file_name TEXT NOT NULL,
    mime_type TEXT NOT NULL DEFAULT 'application/octet-stream',
    size_bytes BIGINT NOT NULL DEFAULT 0,
    storage_path TEXT NOT NULL,
    checksum TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    is_deleted BOOLEAN NOT NULL DEFAULT false,
    deleted_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (
        controller_id IS NOT NULL OR configuration_id IS NOT NULL OR diagnostic_record_id IS NOT NULL OR sync_session_id IS NOT NULL
    )
);

CREATE TABLE IF NOT EXISTS audit_events (
    id BIGSERIAL PRIMARY KEY,
    event_key TEXT NOT NULL,
    user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL DEFAULT '',
    entity_id BIGINT,
    comment TEXT NOT NULL DEFAULT '',
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Совместимость с уже созданными БД: CREATE TABLE IF NOT EXISTS не добавляет новые поля в старые таблицы.
-- Поэтому поля архивирования и мягкого удаления добавляются до индексов, которые на них ссылаются.
ALTER TABLE sync_clients ADD COLUMN IF NOT EXISTS archived_from_object_id BIGINT REFERENCES exploitation_objects(id) ON DELETE SET NULL;

ALTER TABLE controllers ADD COLUMN IF NOT EXISTS archived_from_object_id BIGINT REFERENCES exploitation_objects(id) ON DELETE SET NULL;
ALTER TABLE controllers ADD COLUMN IF NOT EXISTS archived_at TIMESTAMPTZ;
ALTER TABLE controllers ADD COLUMN IF NOT EXISTS is_deleted BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE controllers ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;

ALTER TABLE configurations ADD COLUMN IF NOT EXISTS is_verified BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE configurations ADD COLUMN IF NOT EXISTS is_deleted BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE configurations ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;

ALTER TABLE diagnostic_records ADD COLUMN IF NOT EXISTS is_deleted BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE diagnostic_records ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;

ALTER TABLE attachments ADD COLUMN IF NOT EXISTS is_deleted BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE attachments ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_users_role_id ON users(role_id);
CREATE INDEX IF NOT EXISTS idx_objects_parent_id ON exploitation_objects(parent_id);
CREATE INDEX IF NOT EXISTS idx_user_access_user_object ON user_object_access(user_id, object_id);
CREATE INDEX IF NOT EXISTS idx_sync_clients_object_id ON sync_clients(object_id);
CREATE INDEX IF NOT EXISTS idx_sync_sessions_object_id ON sync_sessions(object_id);
CREATE INDEX IF NOT EXISTS idx_sync_sessions_client_id ON sync_sessions(sync_client_id);
CREATE INDEX IF NOT EXISTS idx_controllers_object_id ON controllers(object_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_controllers_active_object_name ON controllers(object_id, name) WHERE is_deleted=false AND status<>'archived' AND object_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_controllers_archive_state ON controllers(status, is_deleted, archived_at);
CREATE INDEX IF NOT EXISTS idx_configurations_controller_id ON configurations(controller_id);
CREATE INDEX IF NOT EXISTS idx_configurations_deleted ON configurations(is_deleted);
CREATE INDEX IF NOT EXISTS idx_diagnostics_controller_id ON diagnostic_records(controller_id);
CREATE INDEX IF NOT EXISTS idx_diagnostics_deleted ON diagnostic_records(is_deleted);
CREATE INDEX IF NOT EXISTS idx_attachments_controller_id ON attachments(controller_id);
CREATE INDEX IF NOT EXISTS idx_attachments_deleted ON attachments(is_deleted);
CREATE INDEX IF NOT EXISTS idx_audit_user_id ON audit_events(user_id);

CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_users_set_updated_at ON users;
CREATE TRIGGER trg_users_set_updated_at
BEFORE UPDATE ON users
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

DROP TRIGGER IF EXISTS trg_exploitation_objects_set_updated_at ON exploitation_objects;
CREATE TRIGGER trg_exploitation_objects_set_updated_at
BEFORE UPDATE ON exploitation_objects
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

DROP TRIGGER IF EXISTS trg_controllers_set_updated_at ON controllers;
CREATE TRIGGER trg_controllers_set_updated_at
BEFORE UPDATE ON controllers
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

DROP TRIGGER IF EXISTS trg_configurations_set_updated_at ON configurations;
CREATE TRIGGER trg_configurations_set_updated_at
BEFORE UPDATE ON configurations
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

COMMIT;
