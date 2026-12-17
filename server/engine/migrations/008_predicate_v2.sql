-- Predicate grammar v2: recursive boolean AST with `not`, three-valued fail-closed
-- evaluation, and versioned catalog/release requirements.
-- Existing rows keep their recorded version; new writes use v2 explicitly.

INSERT INTO rm.schema_info (key, value) VALUES ('catalogSchemaVersion', '2')
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;

INSERT INTO rm.schema_info (key, value) VALUES ('requirementSchemaVersion', '2')
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;

ALTER TABLE rm.catalog_entry ALTER COLUMN schema_version SET DEFAULT 2;
ALTER TABLE rm.release ALTER COLUMN requirement_schema_version SET DEFAULT 2;
ALTER TABLE rm.requirement ALTER COLUMN schema_version SET DEFAULT 2;
