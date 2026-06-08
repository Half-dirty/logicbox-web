BEGIN;

-- Нормализация типов объектов к фиксированным значениям.
UPDATE exploitation_objects
SET type = CASE lower(trim(type))
    WHEN 'организация' THEN 'organization'
    WHEN 'organization' THEN 'organization'
    WHEN 'участок' THEN 'site'
    WHEN 'site' THEN 'site'
    WHEN 'стенд' THEN 'stand'
    WHEN 'stand' THEN 'stand'
    WHEN 'шкаф' THEN 'cabinet'
    WHEN 'cabinet' THEN 'cabinet'
    ELSE CASE
        WHEN EXISTS (SELECT 1 FROM controllers c WHERE c.object_id=exploitation_objects.id) THEN 'cabinet'
        ELSE 'organization'
    END
END;

-- Служебная организация нужна для аккуратной миграции старых объектов без родителя.
INSERT INTO exploitation_objects (name, type, location, description, status)
SELECT 'Организация не указана', 'organization', '', 'Служебная организация для объектов, созданных до ввода строгой иерархии.', 'active'
WHERE NOT EXISTS (SELECT 1 FROM exploitation_objects WHERE name='Организация не указана')
  AND EXISTS (
      SELECT 1
      FROM exploitation_objects o
      LEFT JOIN exploitation_objects p ON p.id=o.parent_id
      WHERE (o.type<>'organization' AND o.parent_id IS NULL)
         OR (o.type='stand' AND (o.parent_id IS NULL OR p.type<>'site'))
         OR (o.type='cabinet' AND (o.parent_id IS NULL OR p.type NOT IN ('stand','site')))
         OR EXISTS (SELECT 1 FROM controllers c JOIN exploitation_objects co ON co.id=c.object_id WHERE co.type<>'cabinet')
  );

-- Участки без родителя поднимаем под служебную организацию.
UPDATE exploitation_objects
SET parent_id=(SELECT id FROM exploitation_objects WHERE name='Организация не указана' LIMIT 1)
WHERE type='site' AND parent_id IS NULL;

-- Стенды без участка получают служебный участок.
INSERT INTO exploitation_objects (parent_id, name, type, location, description, status)
SELECT (SELECT id FROM exploitation_objects WHERE name='Организация не указана' LIMIT 1), 'Участок не указан', 'site', '', 'Служебный участок для стендов, созданных до ввода строгой иерархии.', 'active'
WHERE EXISTS (
    SELECT 1 FROM exploitation_objects obj
    LEFT JOIN exploitation_objects p ON p.id=obj.parent_id
    WHERE (obj.type='stand' AND (obj.parent_id IS NULL OR p.type<>'site'))
       OR (obj.type='cabinet' AND (obj.parent_id IS NULL OR p.type NOT IN ('stand','site')))
       OR EXISTS (SELECT 1 FROM controllers c JOIN exploitation_objects co ON co.id=c.object_id WHERE co.type NOT IN ('stand','cabinet'))
)
AND NOT EXISTS (SELECT 1 FROM exploitation_objects WHERE name='Участок не указан' AND type='site');

UPDATE exploitation_objects s
SET parent_id=(SELECT id FROM exploitation_objects WHERE name='Участок не указан' AND type='site' LIMIT 1)
FROM exploitation_objects p
WHERE s.type='stand' AND s.parent_id=p.id AND p.type<>'site';

UPDATE exploitation_objects
SET parent_id=(SELECT id FROM exploitation_objects WHERE name='Участок не указан' AND type='site' LIMIT 1)
WHERE type='stand' AND parent_id IS NULL;

-- Если шкаф был напрямую под участком, создаём промежуточный стенд под этим участком.
INSERT INTO exploitation_objects (parent_id, name, type, location, description, status)
SELECT DISTINCT p.id, 'Стенд ' || p.name, 'stand', p.location, 'Автоматически созданный стенд для шкафов, ранее привязанных напрямую к участку.', p.status
FROM exploitation_objects cab
JOIN exploitation_objects p ON p.id=cab.parent_id
WHERE cab.type='cabinet' AND p.type='site'
  AND NOT EXISTS (SELECT 1 FROM exploitation_objects x WHERE x.parent_id=p.id AND x.type='stand' AND x.name='Стенд ' || p.name);

UPDATE exploitation_objects cab
SET parent_id=stand.id
FROM exploitation_objects site
JOIN exploitation_objects stand ON stand.parent_id=site.id AND stand.type='stand' AND stand.name='Стенд ' || site.name
WHERE cab.type='cabinet' AND cab.parent_id=site.id AND site.type='site';

-- Для прочих шкафов с неправильным родителем создаём/используем служебный стенд.
INSERT INTO exploitation_objects (parent_id, name, type, location, description, status)
SELECT (SELECT id FROM exploitation_objects WHERE name='Участок не указан' AND type='site' LIMIT 1), 'Стенд не указан', 'stand', '', 'Служебный стенд для шкафов, созданных до ввода строгой иерархии.', 'active'
WHERE EXISTS (
    SELECT 1 FROM exploitation_objects cab
    LEFT JOIN exploitation_objects p ON p.id=cab.parent_id
    WHERE cab.type='cabinet' AND (cab.parent_id IS NULL OR p.type<>'stand')
)
AND NOT EXISTS (SELECT 1 FROM exploitation_objects WHERE name='Стенд не указан' AND type='stand');

UPDATE exploitation_objects cab
SET parent_id=(SELECT id FROM exploitation_objects WHERE name='Стенд не указан' AND type='stand' LIMIT 1)
WHERE cab.type='cabinet'
  AND (parent_id IS NULL OR NOT EXISTS (SELECT 1 FROM exploitation_objects p WHERE p.id=cab.parent_id AND p.type='stand'));

-- ПЛК, которые были привязаны не к шкафу, переносим в автоматически созданный шкаф внутри этого объекта.
INSERT INTO exploitation_objects (parent_id, name, type, location, description, status)
SELECT DISTINCT
    CASE
        WHEN o.type='stand' THEN o.id
        WHEN o.type='site' THEN (SELECT st.id FROM exploitation_objects st WHERE st.parent_id=o.id AND st.type='stand' ORDER BY st.id LIMIT 1)
        ELSE (SELECT id FROM exploitation_objects WHERE name='Стенд не указан' AND type='stand' LIMIT 1)
    END,
    'Шкаф ' || o.name,
    'cabinet',
    o.location,
    'Автоматически созданный шкаф для ПЛК, ранее привязанных к объекту «' || o.name || '».',
    o.status
FROM exploitation_objects o
WHERE o.type<>'cabinet'
  AND EXISTS (SELECT 1 FROM controllers c WHERE c.object_id=o.id)
  AND NOT EXISTS (SELECT 1 FROM exploitation_objects cab WHERE cab.parent_id=o.id AND cab.type='cabinet' AND cab.name='Шкаф ' || o.name);

UPDATE controllers c
SET object_id=cab.id
FROM exploitation_objects o
JOIN exploitation_objects cab ON cab.name='Шкаф ' || o.name AND cab.type='cabinet'
WHERE c.object_id=o.id AND o.type<>'cabinet';

ALTER TABLE exploitation_objects DROP CONSTRAINT IF EXISTS chk_exploitation_objects_type;
ALTER TABLE exploitation_objects ADD CONSTRAINT chk_exploitation_objects_type
CHECK (type IN ('organization','site','stand','cabinet'));

CREATE OR REPLACE FUNCTION validate_exploitation_object_hierarchy()
RETURNS TRIGGER AS $$
DECLARE
    parent_type TEXT;
    child_bad_count INTEGER;
    controller_count INTEGER;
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

    IF TG_OP='UPDATE' AND NEW.type<>'cabinet' THEN
        SELECT COUNT(*) INTO controller_count FROM controllers WHERE object_id=NEW.id;
        IF controller_count > 0 THEN
            RAISE EXCEPTION 'controllers can be linked only to cabinet objects';
        END IF;
    END IF;

    IF TG_OP='UPDATE' THEN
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
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_validate_exploitation_object_hierarchy ON exploitation_objects;
CREATE TRIGGER trg_validate_exploitation_object_hierarchy
BEFORE INSERT OR UPDATE OF parent_id, type ON exploitation_objects
FOR EACH ROW EXECUTE FUNCTION validate_exploitation_object_hierarchy();

CREATE OR REPLACE FUNCTION validate_controller_object_type()
RETURNS TRIGGER AS $$
DECLARE
    object_type TEXT;
BEGIN
    SELECT type INTO object_type FROM exploitation_objects WHERE id=NEW.object_id;
    IF object_type <> 'cabinet' THEN
        RAISE EXCEPTION 'controllers can be linked only to cabinet objects';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_validate_controller_object_type ON controllers;
CREATE TRIGGER trg_validate_controller_object_type
BEFORE INSERT OR UPDATE OF object_id ON controllers
FOR EACH ROW EXECUTE FUNCTION validate_controller_object_type();

COMMIT;
