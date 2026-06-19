BEGIN;

ALTER TABLE controllers ADD COLUMN IF NOT EXISTS archived_at TIMESTAMPTZ;
ALTER TABLE controllers ADD COLUMN IF NOT EXISTS archived_from_object_id BIGINT REFERENCES exploitation_objects(id) ON DELETE SET NULL;
ALTER TABLE controllers ADD COLUMN IF NOT EXISTS is_deleted BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE controllers ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;

ALTER TABLE configurations ADD COLUMN IF NOT EXISTS is_deleted BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE configurations ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;

ALTER TABLE diagnostic_records ADD COLUMN IF NOT EXISTS is_deleted BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE diagnostic_records ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;

ALTER TABLE attachments ADD COLUMN IF NOT EXISTS is_deleted BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE attachments ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;

-- Архивный ПЛК должен пережить удаление шкафа: если шкаф удалён, ПЛК становится свободным.
ALTER TABLE controllers DROP CONSTRAINT IF EXISTS controllers_object_id_fkey;
ALTER TABLE controllers ALTER COLUMN object_id DROP NOT NULL;
ALTER TABLE controllers ADD CONSTRAINT controllers_object_id_fkey
    FOREIGN KEY (object_id) REFERENCES exploitation_objects(id) ON DELETE SET NULL;

-- Старый UNIQUE(object_id, name) мешает хранить архивную копию и создать новый активный ПЛК с тем же именем.
ALTER TABLE controllers DROP CONSTRAINT IF EXISTS controllers_object_id_name_key;
CREATE UNIQUE INDEX IF NOT EXISTS idx_controllers_active_object_name
    ON controllers(object_id, name)
    WHERE is_deleted=false AND status<>'archived' AND object_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_controllers_archive_state ON controllers(status, is_deleted, archived_at);
CREATE INDEX IF NOT EXISTS idx_configurations_deleted ON configurations(is_deleted);
CREATE INDEX IF NOT EXISTS idx_diagnostics_deleted ON diagnostic_records(is_deleted);
CREATE INDEX IF NOT EXISTS idx_attachments_deleted ON attachments(is_deleted);

CREATE OR REPLACE FUNCTION prevent_unsafe_controller_delete()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'controllers must be soft-deleted with is_deleted flag, not physically deleted';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_prevent_unsafe_controller_delete ON controllers;
CREATE TRIGGER trg_prevent_unsafe_controller_delete
BEFORE DELETE ON controllers
FOR EACH ROW EXECUTE FUNCTION prevent_unsafe_controller_delete();

COMMIT;

BEGIN;

CREATE OR REPLACE FUNCTION prevent_unsafe_exploitation_object_delete()
RETURNS TRIGGER AS $$
DECLARE
    child_count INTEGER;
    controller_count INTEGER;
    sync_client_count INTEGER;
    sync_session_count INTEGER;
BEGIN
    SELECT COUNT(*) INTO child_count FROM exploitation_objects WHERE parent_id=OLD.id;
    SELECT COUNT(*) INTO controller_count FROM controllers WHERE object_id=OLD.id AND is_deleted=false AND status<>'archived';
    SELECT COUNT(*) INTO sync_client_count FROM sync_clients WHERE object_id=OLD.id;
    SELECT COUNT(*) INTO sync_session_count FROM sync_sessions WHERE object_id=OLD.id;

    IF child_count > 0 OR controller_count > 0 OR sync_client_count > 0 OR sync_session_count > 0 THEN
        RAISE EXCEPTION 'object is not empty: children %, active controllers %, sync clients %, sync sessions %', child_count, controller_count, sync_client_count, sync_session_count;
    END IF;

    RETURN OLD;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_prevent_unsafe_object_delete ON exploitation_objects;
CREATE TRIGGER trg_prevent_unsafe_object_delete
BEFORE DELETE ON exploitation_objects
FOR EACH ROW EXECUTE FUNCTION prevent_unsafe_exploitation_object_delete();

COMMIT;
