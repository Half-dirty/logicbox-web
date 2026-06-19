BEGIN;

-- Жёсткие ограничения на новые/изменяемые значения. NOT VALID не ломает старые данные,
-- но не даёт заносить мусорные статусы через ручной HTTP-запрос или прямой SQL.
ALTER TABLE exploitation_objects DROP CONSTRAINT IF EXISTS chk_exploitation_objects_type;
ALTER TABLE exploitation_objects ADD CONSTRAINT chk_exploitation_objects_type
    CHECK (type IN ('organization','site','stand','cabinet')) NOT VALID;

ALTER TABLE exploitation_objects DROP CONSTRAINT IF EXISTS chk_exploitation_objects_status;
ALTER TABLE exploitation_objects ADD CONSTRAINT chk_exploitation_objects_status
    CHECK (status IN ('active','detached')) NOT VALID;

ALTER TABLE controllers DROP CONSTRAINT IF EXISTS chk_controllers_status;
ALTER TABLE controllers ADD CONSTRAINT chk_controllers_status
    CHECK (status IN ('active','inactive','archived','deleted','free')) NOT VALID;

ALTER TABLE user_object_access DROP CONSTRAINT IF EXISTS chk_user_object_access_level;
ALTER TABLE user_object_access ADD CONSTRAINT chk_user_object_access_level
    CHECK (access_level IN ('read','write','verify')) NOT VALID;

COMMIT;

BEGIN;

ALTER TABLE users DROP CONSTRAINT IF EXISTS chk_users_status;
ALTER TABLE users ADD CONSTRAINT chk_users_status
    CHECK (status IN ('active','blocked')) NOT VALID;

COMMIT;
