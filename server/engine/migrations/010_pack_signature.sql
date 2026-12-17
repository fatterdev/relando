-- ADR-0010 §10 supply chain follow-up (F3): pack signatures.
-- Optional Ed25519 detached signature over the canonical bundle content hash.
-- Columns stay nullable so unsigned legacy rows keep working; the control
-- plane stores a signature when supplied and, when ENGINE_PACK_TRUST is
-- configured, only accepts ext.* archive publishes with a valid signature.
-- Idempotent: safe to re-apply.
ALTER TABLE rm.extension_manifest ADD COLUMN IF NOT EXISTS signature_json jsonb;
ALTER TABLE rm.extension_manifest ADD COLUMN IF NOT EXISTS signing_key_id text;
ALTER TABLE rm.extension_manifest ADD COLUMN IF NOT EXISTS signed_hash text;
