BEGIN;

-- Перед включением уникального признака текущей конфигурации оставляем текущей только последнюю
-- конфигурацию каждого контроллера. Это защищает БД от ситуации, когда у одного ПЛК несколько
-- конфигураций одновременно помечены как текущие.
WITH ranked AS (
    SELECT id,
           row_number() OVER (PARTITION BY controller_id ORDER BY captured_at DESC, id DESC) AS rn
    FROM configurations
    WHERE is_current = true
)
UPDATE configurations cfg
SET is_current = false
FROM ranked r
WHERE cfg.id = r.id AND r.rn > 1;

CREATE UNIQUE INDEX IF NOT EXISTS idx_configurations_one_current_per_controller
ON configurations(controller_id)
WHERE is_current = true;

-- Усиленная проверка иерархии объектов. Тип объекта можно менять только пока объект не включен
-- в иерархию, не имеет дочерних объектов, ПЛК и локальных клиентов.
CREATE OR REPLACE FUNCTION validate_exploitation_object_hierarchy()
RETURNS TRIGGER AS $$
DECLARE
    parent_type TEXT;
    child_bad_count INTEGER;
    child_count INTEGER;
    controller_count INTEGER;
    sync_client_count INTEGER;
BEGIN
    IF NEW.type NOT IN ('organization','site','stand','cabinet') THEN
        RAISE EXCEPTION 'invalid exploitation object type: %', NEW.type;
    END IF;

    IF NEW.type='organization' AND NEW.parent_id IS NOT NULL THEN
        RAISE EXCEPTION 'organization must not have parent_id';
    END IF;

    IF NEW.type<>'organization' AND NEW.parent_id IS NULL THEN
        RAISE EXCEPTION 'object type % must have parent_id', NEW.type;
    END IF;

    IF NEW.parent_id IS NOT NULL THEN
        SELECT type INTO parent_type FROM exploitation_objects WHERE id=NEW.parent_id;
        IF NEW.type='site' AND parent_type<>'organization' THEN
            RAISE EXCEPTION 'site parent must be organization';
        ELSIF NEW.type='stand' AND parent_type<>'site' THEN
            RAISE EXCEPTION 'stand parent must be site';
        ELSIF NEW.type='cabinet' AND parent_type<>'stand' THEN
            RAISE EXCEPTION 'cabinet parent must be stand';
        END IF;
    END IF;

    IF TG_OP='UPDATE' AND NEW.type IS DISTINCT FROM OLD.type THEN
        IF OLD.parent_id IS NOT NULL THEN
            RAISE EXCEPTION 'object type cannot be changed after parent object was assigned';
        END IF;

        SELECT COUNT(*) INTO child_count FROM exploitation_objects WHERE parent_id=OLD.id;
        IF child_count > 0 THEN
            RAISE EXCEPTION 'object type cannot be changed while child objects exist';
        END IF;

        SELECT COUNT(*) INTO controller_count FROM controllers WHERE object_id=OLD.id;
        IF controller_count > 0 THEN
            RAISE EXCEPTION 'object type cannot be changed while controllers are linked';
        END IF;

        SELECT COUNT(*) INTO sync_client_count FROM sync_clients WHERE object_id=OLD.id;
        IF sync_client_count > 0 THEN
            RAISE EXCEPTION 'object type cannot be changed while sync clients are linked';
        END IF;
    END IF;

    IF NEW.type<>'cabinet' THEN
        SELECT COUNT(*) INTO controller_count FROM controllers WHERE object_id=NEW.id;
        IF controller_count > 0 THEN
            RAISE EXCEPTION 'controllers can be linked only to cabinet objects';
        END IF;

        SELECT COUNT(*) INTO sync_client_count FROM sync_clients WHERE object_id=NEW.id;
        IF sync_client_count > 0 THEN
            RAISE EXCEPTION 'sync clients can be linked only to cabinet objects';
        END IF;
    END IF;

    SELECT COUNT(*) INTO child_bad_count
    FROM exploitation_objects child
    WHERE child.parent_id=NEW.id AND NOT (
        (NEW.type='organization' AND child.type='site') OR
        (NEW.type='site' AND child.type='stand') OR
        (NEW.type='stand' AND child.type='cabinet')
    );
    IF child_bad_count > 0 THEN
        RAISE EXCEPTION 'new object type is incompatible with existing child objects';
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_validate_exploitation_object_hierarchy ON exploitation_objects;
CREATE TRIGGER trg_validate_exploitation_object_hierarchy
BEFORE INSERT OR UPDATE OF parent_id, type ON exploitation_objects
FOR EACH ROW EXECUTE FUNCTION validate_exploitation_object_hierarchy();

CREATE OR REPLACE FUNCTION validate_sync_client_object_type()
RETURNS TRIGGER AS $$
DECLARE
    object_type TEXT;
BEGIN
    SELECT type INTO object_type FROM exploitation_objects WHERE id=NEW.object_id;
    IF object_type <> 'cabinet' THEN
        RAISE EXCEPTION 'sync clients can be linked only to cabinet objects';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_validate_sync_client_object_type ON sync_clients;
CREATE TRIGGER trg_validate_sync_client_object_type
BEFORE INSERT OR UPDATE OF object_id ON sync_clients
FOR EACH ROW EXECUTE FUNCTION validate_sync_client_object_type();

COMMIT;
