-- C5/M3: parameter and provider admission (C5-D1, C5-D2).
--
-- Admission is a control-plane state machine, not a runtime execution gate:
-- the rows decide which contracts and provider edges may be *resolved*;
-- execution stays gated by planDigest + supplyLockDigest (P14).
--
-- rm.parameter_admission holds one row per parameter contract
-- (parameter_id, schema_version). The contract is immutable for that key: a
-- semantic change needs a new schema_version, so contract_digest is the
-- comparison token (pkg/paramcatalog.ContractDigest) and contract_json is the
-- typed contract. proposed_digest keeps the first proposal digest so an owner
-- amendment before admission is auditable.
--
-- rm.provider_admission holds one row per provider edge
-- (parameter_id, schema_version, pack_id, rev). Admission of an edge is
-- separate from the pack pin and from the pack signature: the trust decision
-- stays in pkg/packsig against the existing pack trust store (C5-D3), so these
-- tables hold no key material, no signature and no secret.
--
-- The state columns are intentionally not CHECK-constrained: the closed set
-- and the transition table live in server/engine/internal/admission (one
-- writer, one source of truth), and a second list in SQL would drift.
--
-- Additive and idempotent: no existing table or row is modified.
CREATE TABLE IF NOT EXISTS rm.parameter_admission (
  parameter_id    text NOT NULL,
  schema_version  integer NOT NULL,
  state           text NOT NULL,
  contract_json   jsonb NOT NULL,
  contract_digest text NOT NULL,
  proposed_digest text,
  owner           text NOT NULL,
  proposer        text,
  proposer_kind   text,
  pack_id         text,
  pack_rev        integer,
  justification   text,
  decision_by     text,
  decided_at      timestamptz,
  replaced_by     integer,
  impact_json     jsonb,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (parameter_id, schema_version)
);

CREATE INDEX IF NOT EXISTS parameter_admission_state_idx
  ON rm.parameter_admission (state);

-- The admission queue filters by owner (the authorization subject).
CREATE INDEX IF NOT EXISTS parameter_admission_owner_idx
  ON rm.parameter_admission (owner);

-- "Which contracts did this pack propose?" for the Gallery/Provider surfaces.
CREATE INDEX IF NOT EXISTS parameter_admission_pack_idx
  ON rm.parameter_admission (pack_id);

CREATE TABLE IF NOT EXISTS rm.provider_admission (
  parameter_id    text NOT NULL,
  schema_version  integer NOT NULL,
  pack_id         text NOT NULL,
  rev             integer NOT NULL,
  state           text NOT NULL,
  contract_digest text,
  capabilities    text[],
  risk_class      text,
  proposed_by     text,
  decision_by     text,
  decided_at      timestamptz,
  revoked_by      text,
  revoked_at      timestamptz,
  revoke_reason   text,
  amended_at      timestamptz,
  amended_reason  text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (parameter_id, schema_version, pack_id, rev)
);

CREATE INDEX IF NOT EXISTS provider_admission_state_idx
  ON rm.provider_admission (state);

CREATE INDEX IF NOT EXISTS provider_admission_pack_idx
  ON rm.provider_admission (pack_id);
