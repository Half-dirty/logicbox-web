BEGIN;

-- Статус limited убран из модели объекта эксплуатации.
-- Старые записи с limited переводятся в обычный рабочий статус active.
UPDATE exploitation_objects
SET status='active'
WHERE status='limited';

ALTER TABLE exploitation_objects DROP CONSTRAINT IF EXISTS chk_exploitation_objects_status;
ALTER TABLE exploitation_objects ADD CONSTRAINT chk_exploitation_objects_status
    CHECK (status IN ('active','detached')) NOT VALID;

COMMIT;
