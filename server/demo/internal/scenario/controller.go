package scenario

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/server/demo/internal/engine"
	"github.com/google/uuid"
)

const failureMessage = "precheck: free space on DATA volume is 2.1 GiB (minimum 5 GiB)"

func (s *Service) reportState(ctx context.Context, cycle *Cycle, h *Host) error {
	_, applied, _, _ := h.Flags()
	state := engine.ObservedState{
		ReportedAt:        time.Now().UTC().Format(time.RFC3339Nano),
		Dimensions:        map[string]any{"os.hostname": h.Spec.Name, "os.build": "10.0.20348", "sql.shared": 51},
		JournalSource:     "agent",
		ProbeAPI:          3,
		VocabularyVersion: matcher.VocabularyVersion,
		KnownParameters:   &s.known,
		Platform:          "windows",
		Endpoints:         []engine.Endpoint{{EndpointID: endpointID, Kind: "sqlserver", Scope: "instance"}},
	}
	if applied {
		state.AppliedEntries = []engine.AppliedEntry{{
			EntryID:     entryID,
			Rev:         cycle.EntryRev,
			ContentHash: s.artifact.ContentHash,
			AppliedAt:   time.Now().UTC().Format(time.RFC3339Nano),
			Source:      "agent",
		}}
	}
	return s.Engine.PutState(ctx, h.ID, state)
}

func (s *Service) reportObservation(ctx context.Context, cycle *Cycle, h *Host, plan *engine.ProbePlan) error {
	req := engine.ProbeRequest{
		ParameterID:   parameterID,
		SchemaVersion: 2,
		ProviderRef:   providerRef,
		EndpointID:    endpointID,
		Placement:     "host",
	}
	lockDigest := ""
	if plan != nil {
		lockDigest = plan.LockDigest
		for _, candidate := range plan.Requests {
			if candidate.ParameterID == parameterID {
				req = candidate
				break
			}
		}
	}
	if req.EndpointID == "" {
		req.EndpointID = endpointID
	}
	if req.ProviderRef == "" {
		req.ProviderRef = providerRef
	}
	if req.SchemaVersion == 0 {
		req.SchemaVersion = 2
	}
	report := engine.ObservationReport{
		HostID:            h.ID,
		LockDigest:        lockDigest,
		ProbeAPI:          3,
		VocabularyVersion: matcher.VocabularyVersion,
		Observations: []engine.Observation{{
			HostID:        h.ID,
			EndpointID:    req.EndpointID,
			ParameterID:   req.ParameterID,
			SchemaVersion: req.SchemaVersion,
			Value:         h.Version,
			ObservedAt:    time.Now().UTC().Format(time.RFC3339Nano),
			Status:        "ok",
			ProviderRef:   req.ProviderRef,
		}},
	}
	res, err := s.Engine.ReportObservations(ctx, h.ID, report)
	if err != nil {
		return err
	}
	if res.Accepted == 0 {
		return fmt.Errorf("observation rejected: %+v", res.Rejected)
	}
	h.Mark(boolPtr(true), nil, nil, nil)
	return nil
}

func (s *Service) runHost(ctx context.Context, cycle *Cycle, h *Host) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		due, err := s.Engine.Due(ctx, h.ID)
		if err != nil {
			log.Printf("demo: due %s: %v", h.ID, err)
			continue
		}
		observed, _, _, _ := h.Flags()
		if due.Collection != nil && due.Collection.State == "collecting" && !observed {
			time.Sleep(2 * time.Second)
			if err := s.reportObservation(ctx, cycle, h, due.ProbePlan); err != nil {
				log.Printf("demo: observe %s: %v", h.ID, err)
				continue
			}
			cycle.Append(Event{Actor: "agent", Kind: "probe.observed", HostID: h.ID,
				Title: "Observation reported", Detail: parameterID + "=" + h.Version,
				Payload: map[string]any{"parameterId": parameterID, "value": h.Version}})
			continue
		}
		done, err := s.runJobs(ctx, cycle, h, due)
		if err != nil {
			log.Printf("demo: jobs %s: %v", h.ID, err)
			continue
		}
		if done {
			return
		}
	}
}

func (s *Service) runJobs(ctx context.Context, cycle *Cycle, h *Host, due engine.Due) (bool, error) {
	for _, job := range due.InstallJobs {
		if job.EntryID != entryID {
			continue
		}
		switch job.State {
		case "queued":
			if err := s.Engine.TransitionJob(ctx, h.ID, job.JobID, uuid.NewString(), "installing", nil, ""); err != nil {
				return false, err
			}
			cycle.Append(Event{Actor: "agent", Kind: "job.installing", HostID: h.ID,
				Title: "Applying " + entryID, Detail: h.Spec.Name,
				Payload: map[string]any{"jobId": job.JobID, "state": "installing"}})
			time.Sleep(1200 * time.Millisecond)
			fallthrough
		case "installing":
			if h.Spec.Fail {
				code := 1
				if err := s.Engine.TransitionJob(ctx, h.ID, job.JobID, uuid.NewString(), "failed", &code, failureMessage); err != nil {
					return false, err
				}
				h.Mark(nil, nil, nil, boolPtr(true))
				cycle.Append(Event{Actor: "engine", Kind: "job.failed", HostID: h.ID,
					Title: "Precheck failed", Detail: failureMessage,
					Payload: map[string]any{"jobId": job.JobID, "state": "failed", "error": failureMessage}})
				return true, nil
			}
			code := 0
			if err := s.Engine.TransitionJob(ctx, h.ID, job.JobID, uuid.NewString(), "succeeded", &code, ""); err != nil {
				return false, err
			}
			h.Mark(nil, boolPtr(true), nil, nil)
			if err := s.reportState(ctx, cycle, h); err != nil {
				return false, err
			}
			cycle.Append(Event{Actor: "agent", Kind: "job.succeeded", HostID: h.ID,
				Title: "Baseline applied", Detail: h.Spec.Name + " reports " + entryID + "@" + fmt.Sprint(cycle.EntryRev),
				Payload: map[string]any{"jobId": job.JobID, "state": "succeeded", "exitCode": 0}})
			return true, nil
		case "failed":
			h.Mark(nil, nil, nil, boolPtr(true))
			return true, nil
		case "succeeded":
			_, applied, _, _ := h.Flags()
			if !applied {
				h.Mark(nil, boolPtr(true), nil, nil)
				if err := s.reportState(ctx, cycle, h); err != nil {
					return false, err
				}
			}
			return true, nil
		}
	}
	return false, nil
}

// runCanaryGate seeds the late failure host only after the canary is satisfied,
// so the release always demonstrates a successful canary and a diagnosed
// failure rather than a canary that blocks every other host.
func (s *Service) runCanaryGate(ctx context.Context, cycle *Cycle) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var late *Host
	for _, h := range cycle.Hosts {
		if h.Spec.Late {
			late = h
			break
		}
	}
	if late == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if _, _, reported, _ := late.Flags(); reported {
			return
		}
		fleet, err := s.Engine.GetFleet(ctx, cycle.ReleaseID)
		if err != nil {
			continue
		}
		canaryDone := false
		for _, row := range fleet.Hosts {
			if strings.HasPrefix(row.HostID, cycle.Prefix) && row.State == "satisfied" {
				canaryDone = true
				break
			}
		}
		if !canaryDone {
			continue
		}
		if err := s.reportState(ctx, cycle, late); err != nil {
			log.Printf("demo: seed late host: %v", err)
			continue
		}
		if err := s.reportObservation(ctx, cycle, late, nil); err != nil {
			log.Printf("demo: observe late host: %v", err)
			continue
		}
		late.Mark(nil, nil, boolPtr(true), nil)
		cycle.Append(Event{Actor: "agent", Kind: "host.reported", HostID: late.ID,
			Title: "Host joined", Detail: late.Spec.Name + " reported after the canary; plan is ready",
			Payload: map[string]any{"version": late.Version}})
		go s.runHost(ctx, cycle, late)
		return
	}
}

func boolPtr(v bool) *bool { return &v }
