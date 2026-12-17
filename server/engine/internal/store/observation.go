package store

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/fatterdev/relando/pkg/supply"
	"github.com/jackc/pgx/v5"
)

// UpsertParameterObservations stores a report's observations atomically: the
// latest row per (host, endpoint, parameter) and one history row per item.
func (db *DB) UpsertParameterObservations(ctx context.Context, observations []supply.Observation) error {
	if len(observations) == 0 {
		return nil
	}
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	for _, obs := range observations {
		if obs.HostID == "" || obs.ParameterID == "" {
			return fmt.Errorf("observation hostId/parameterId required (fail-closed)")
		}
		valueJSON, err := json.Marshal(obs.Value)
		if err != nil {
			return fmt.Errorf("observation %s/%s: value: %w", obs.HostID, obs.ParameterID, err)
		}
		if obs.Value == nil {
			valueJSON = nil
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO rm.parameter_observation
				(host_id, endpoint_id, parameter_id, schema_version, value_json, status,
				 observed_at, reported_at, provider_ref, provider_version,
				 provider_content_hash, signing_key_id, evidence_ref, error_code, error_detail)
			VALUES ($1,$2,$3,$4,$5,$6,$7,now(),$8,$9,$10,$11,$12,$13,$14)
			ON CONFLICT (host_id, endpoint_id, parameter_id) DO UPDATE SET
				schema_version = EXCLUDED.schema_version,
				value_json = EXCLUDED.value_json,
				status = EXCLUDED.status,
				observed_at = EXCLUDED.observed_at,
				reported_at = now(),
				provider_ref = EXCLUDED.provider_ref,
				provider_version = EXCLUDED.provider_version,
				provider_content_hash = EXCLUDED.provider_content_hash,
				signing_key_id = EXCLUDED.signing_key_id,
				evidence_ref = EXCLUDED.evidence_ref,
				error_code = EXCLUDED.error_code,
				error_detail = EXCLUDED.error_detail
			WHERE rm.parameter_observation.observed_at <= EXCLUDED.observed_at`,
			obs.HostID, obs.EndpointID, obs.ParameterID, obs.SchemaVersion, valueJSON, obs.Status,
			obs.ObservedAt, obs.ProviderRef, nullString(obs.ProviderVersion),
			nullString(obs.ProviderContentHash), nullString(obs.SigningKeyID),
			nullString(obs.EvidenceRef), nullString(obs.ErrorCode), nullString(obs.ErrorDetail),
		); err != nil {
			return fmt.Errorf("observation %s/%s: %w", obs.HostID, obs.ParameterID, err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO rm.parameter_observation_history
				(host_id, endpoint_id, parameter_id, schema_version, value_json, status,
				 observed_at, reported_at, provider_ref, provider_version,
				 provider_content_hash, signing_key_id, evidence_ref, error_code, error_detail)
			VALUES ($1,$2,$3,$4,$5,$6,$7,now(),$8,$9,$10,$11,$12,$13,$14)`,
			obs.HostID, obs.EndpointID, obs.ParameterID, obs.SchemaVersion, valueJSON, obs.Status,
			obs.ObservedAt, obs.ProviderRef, nullString(obs.ProviderVersion),
			nullString(obs.ProviderContentHash), nullString(obs.SigningKeyID),
			nullString(obs.EvidenceRef), nullString(obs.ErrorCode), nullString(obs.ErrorDetail),
		); err != nil {
			return fmt.Errorf("observation history %s/%s: %w", obs.HostID, obs.ParameterID, err)
		}
	}
	return tx.Commit(ctx)
}

// UpsertParameterObservation stores one observation.
func (db *DB) UpsertParameterObservation(ctx context.Context, obs supply.Observation) error {
	return db.UpsertParameterObservations(ctx, []supply.Observation{obs})
}

// ListParameterObservations returns the latest observations for one host.
func (db *DB) ListParameterObservations(ctx context.Context, hostID string) ([]supply.Observation, error) {
	rows, err := db.Pool.Query(ctx, observationSelect+` WHERE host_id=$1 ORDER BY parameter_id, endpoint_id`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanObservations(rows)
}

// ListAllParameterObservations returns the latest observations grouped by host.
func (db *DB) ListAllParameterObservations(ctx context.Context) (map[string][]supply.Observation, error) {
	rows, err := db.Pool.Query(ctx, observationSelect+` ORDER BY host_id, parameter_id, endpoint_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]supply.Observation{}
	for rows.Next() {
		obs, err := scanObservation(rows)
		if err != nil {
			return nil, err
		}
		out[obs.HostID] = append(out[obs.HostID], obs)
	}
	return out, rows.Err()
}

const observationSelect = `
	SELECT host_id, endpoint_id, parameter_id, schema_version, value_json, status,
	       observed_at, provider_ref, COALESCE(provider_version,''),
	       COALESCE(provider_content_hash,''), COALESCE(signing_key_id,''),
	       COALESCE(evidence_ref,''), COALESCE(error_code,''), COALESCE(error_detail,'')
	FROM rm.parameter_observation`

type observationScanner interface {
	Scan(dest ...any) error
}

func scanObservation(row observationScanner) (supply.Observation, error) {
	var obs supply.Observation
	var valueJSON []byte
	if err := row.Scan(
		&obs.HostID, &obs.EndpointID, &obs.ParameterID, &obs.SchemaVersion, &valueJSON, &obs.Status,
		&obs.ObservedAt, &obs.ProviderRef, &obs.ProviderVersion,
		&obs.ProviderContentHash, &obs.SigningKeyID, &obs.EvidenceRef,
		&obs.ErrorCode, &obs.ErrorDetail,
	); err != nil {
		return obs, err
	}
	if len(valueJSON) > 0 {
		if err := json.Unmarshal(valueJSON, &obs.Value); err != nil {
			return obs, fmt.Errorf("observation %s/%s value: %w", obs.HostID, obs.ParameterID, err)
		}
	}
	return obs, nil
}

func scanObservations(rows pgx.Rows) ([]supply.Observation, error) {
	var out []supply.Observation
	for rows.Next() {
		obs, err := scanObservation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, obs)
	}
	return out, rows.Err()
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}
