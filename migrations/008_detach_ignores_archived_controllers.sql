BEGIN;

-- При отвязке объекта архивные и удалённые ПЛК не считаются активной привязкой.
-- Это выравнивает серверную проверку objectSafetyState и DB-trigger:
-- шкаф с заархивированными ПЛК считается пустым и может быть отвязан/удалён.
CREATE OR REPLACE FUNCTION validate_exploitation_object_hierarchy()
RETURNS TRIGGER AS $$
DECLARE
    parent_type TEXT;
    child_bad_count INTEGER;
    child_count INTEGER;
    controller_count INTEGER;
    sync_client_count INTEGER;
    sync_session_count INTEGER;
BEGIN
    IF NEW.type NOT IN ('organization','site','stand','cabinet') THEN
        RAISE EXCEPTION 'invalid exploitation object type: %', NEW.type;
    END IF;

    IF NEW.type='organization' AND NEW.parent_id IS NOT NULL THEN
        RAISE EXCEPTION 'organization must not have parent_id';
    END IF;

    IF NEW.type<>'organization' AND NEW.parent_id IS NULL AND NEW.status<>'detached' THEN
        RAISE EXCEPTION 'object type % must have parent_id', NEW.type;
    END IF;

    IF NEW.status='detached' THEN
        SELECT COUNT(*) INTO child_count
        FROM exploitation_objects
        WHERE parent_id=NEW.id;

        SELECT COUNT(*) INTO controller_count
        FROM controllers
        WHERE object_id=NEW.id
          AND is_deleted=false
          AND status<>'archived';

        SELECT COUNT(*) INTO sync_client_count
        FROM sync_clients
        WHERE object_id=NEW.id;

        SELECT COUNT(*) INTO sync_session_count
        FROM sync_sessions
        WHERE object_id=NEW.id;

        IF child_count > 0 OR controller_count > 0 OR sync_client_count > 0 OR sync_session_count > 0 THEN
            RAISE EXCEPTION 'only empty objects can be detached';
        END IF;
    END IF;

    IF NEW.parent_id IS NOT NULL THEN
        SELECT type INTO parent_type
        FROM exploitation_objects
        WHERE id=NEW.parent_id;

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

        SELECT COUNT(*) INTO child_count
        FROM exploitation_objects
        WHERE parent_id=OLD.id;

        IF child_count > 0 THEN
            RAISE EXCEPTION 'object type cannot be changed while child objects exist';
        END IF;

        SELECT COUNT(*) INTO controller_count
        FROM controllers
        WHERE object_id=OLD.id
          AND is_deleted=false
          AND status<>'archived';

        IF controller_count > 0 THEN
            RAISE EXCEPTION 'object type cannot be changed while active controllers are linked';
        END IF;

        SELECT COUNT(*) INTO sync_client_count
        FROM sync_clients
        WHERE object_id=OLD.id;

        IF sync_client_count > 0 THEN
            RAISE EXCEPTION 'object type cannot be changed while sync clients are linked';
        END IF;
    END IF;

    IF NEW.type<>'cabinet' THEN
        SELECT COUNT(*) INTO controller_count
        FROM controllers
        WHERE object_id=NEW.id
          AND is_deleted=false
          AND status<>'archived';

        IF controller_count > 0 THEN
            RAISE EXCEPTION 'controllers can be linked only to cabinet objects';
        END IF;

        SELECT COUNT(*) INTO sync_client_count
        FROM sync_clients
        WHERE object_id=NEW.id;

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

COMMIT;
