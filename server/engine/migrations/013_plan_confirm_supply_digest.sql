-- C4/P14: bind the effective supply-chain lock to the plan confirmation. The
-- canonical planDigest remains the ordered entry sequence; the supply digest is
-- an additional binding so a changed provider/endpoint closure requires a new
-- confirmation. Existing rows keep NULL and are treated as legacy.
ALTER TABLE rm.host_plan_confirm
  ADD COLUMN IF NOT EXISTS supply_lock_digest text;
