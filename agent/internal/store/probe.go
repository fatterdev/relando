package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/fatterdev/relando/pkg/supply"
)

// UpsertProbeObservations caches accepted probe observations so every Agent
// tick computes the same plan dimensions as the Engine. Only ok observations
// are stored; error observations are not evidence.
func (s *Store) UpsertProbeObservations(ctx context.Context, observations []supply.Observation) error {
	for _, obs := range observations {
		if obs.Status != supply.StatusOK {
			continue
		}
		value, err := json.Marshal(obs.Value)
		if err != nil {
			return fmt.Errorf("probe observation %s/%s: value: %w", obs.ParameterID, obs.EndpointID, err)
		}
		if _, err := s.db.ExecContext(ctx, `
			INSERT INTO probe_observations
				(parameter_id, endpoint_id, schema_version, value_json, observed_at,
				 provider_ref, provider_content_hash, signing_key_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
			ON CONFLICT (parameter_id, endpoint_id) DO UPDATE SET
				schema_version = excluded.schema_version,
				value_json = excluded.value_json,
				observed_at = excluded.observed_at,
				provider_ref = excluded.provider_ref,
				provider_content_hash = excluded.provider_content_hash,
				signing_key_id = excluded.signing_key_id
			WHERE excluded.observed_at >= probe_observations.observed_at`,
			obs.ParameterID, obs.EndpointID, obs.SchemaVersion, string(value),
			obs.ObservedAt.UTC().Format(time.RFC3339Nano),
			obs.ProviderRef, obs.ProviderContentHash, obs.SigningKeyID); err != nil {
			return fmt.Errorf("probe observation %s/%s: %w", obs.ParameterID, obs.EndpointID, err)
		}
	}
	return nil
}

// ListProbeObservations returns the cached ok observations.
func (s *Store) ListProbeObservations(ctx context.Context) ([]supply.Observation, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT parameter_id, endpoint_id, schema_version, value_json, observed_at,
		       provider_ref, provider_content_hash, signing_key_id
		FROM probe_observations ORDER BY parameter_id, endpoint_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []supply.Observation
	for rows.Next() {
		var obs supply.Observation
		var valueJSON, observedAt string
		if err := rows.Scan(&obs.ParameterID, &obs.EndpointID, &obs.SchemaVersion, &valueJSON, &observedAt,
			&obs.ProviderRef, &obs.ProviderContentHash, &obs.SigningKeyID); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(valueJSON), &obs.Value); err != nil {
			return nil, fmt.Errorf("probe observation %s/%s: %w", obs.ParameterID, obs.EndpointID, err)
		}
		obs.ObservedAt, _ = time.Parse(time.RFC3339Nano, observedAt)
		obs.Status = supply.StatusOK
		out = append(out, obs)
	}
	return out, rows.Err()
}
