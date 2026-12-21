// Package engine is the demo's thin Engine API client.
//
// The demo service is not an Agent: it drives the real Engine control plane
// (catalog, releases, fleet, confirm) and simulates the fleet's Agents with the
// same machine endpoints the real Agent uses (/state, /observations, /due,
// job transitions). Operator writes use a lab login session; machine calls use
// the shared ENGINE_API_KEY.
package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"
)

// Client talks to one lab-mode Engine.
type Client struct {
	BaseURL string
	APIKey  string
	HTTP    *http.Client
	csrf    string
}

// New returns a client with a cookie jar for the lab operator session.
func New(baseURL, apiKey string) (*Client, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		APIKey:  apiKey,
		HTTP: &http.Client{
			Timeout: 45 * time.Second,
			Jar:     jar,
		},
	}, nil
}

// Health waits for /healthz. It is intentionally unauthenticated.
func (c *Client) Health(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/healthz", nil)
	if err != nil {
		return err
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz: %s", res.Status)
	}
	return nil
}

// Login creates a lab operator session. The demo Engine runs with OIDC
// disabled; the login is the same lab path the Portal uses.
func (c *Client) Login(ctx context.Context, role string) error {
	body, _ := json.Marshal(map[string]string{"apiKey": c.APIKey, "role": role})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.api("/auth/lab"), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusNoContent {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
		return fmt.Errorf("lab login: %s: %s", res.Status, b)
	}
	c.csrf = c.cookieValue("rm_csrf")
	if c.csrf == "" {
		return fmt.Errorf("lab login: rm_csrf cookie missing")
	}
	return nil
}

func (c *Client) cookieValue(name string) string {
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return ""
	}
	for _, ck := range c.HTTP.Jar.Cookies(u) {
		if ck.Name == name {
			return ck.Value
		}
	}
	return ""
}

func (c *Client) api(path string) string {
	if strings.HasPrefix(path, "/api/") {
		return c.BaseURL + path
	}
	return c.BaseURL + "/api/rm/v1" + path
}

func (c *Client) machine(method, path string, in, out any) error {
	return c.do(method, path, in, out, false, true)
}

func (c *Client) operator(method, path string, in, out any) error {
	return c.do(method, path, in, out, true, true)
}

func (c *Client) do(method, path string, in, out any, operator, retry bool) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.api(path), body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if operator {
		if c.csrf != "" {
			req.Header.Set("X-Relando-CSRF", c.csrf)
		}
	} else {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	// A long-lived local service can outlive its lab operator session (the
	// Render restart usually refreshes it). Re-login once and retry the
	// operator call instead of failing the cycle.
	if res.StatusCode == http.StatusUnauthorized && operator && retry {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 2048))
		_ = res.Body.Close()
		if err := c.Login(context.Background(), "admin"); err != nil {
			return err
		}
		return c.do(method, path, in, out, operator, false)
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		return &APIError{Method: method, Path: path, Status: res.StatusCode, Body: strings.TrimSpace(string(b))}
	}
	if out != nil && res.StatusCode != http.StatusNoContent {
		if err := json.NewDecoder(res.Body).Decode(out); err != nil && err != io.EOF {
			return fmt.Errorf("%s %s: decode: %w", method, path, err)
		}
	}
	return nil
}

// APIError carries the Engine's status and body for typed handling.
type APIError struct {
	Method string
	Path   string
	Status int
	Body   string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("%s %s: %d: %s", e.Method, e.Path, e.Status, e.Body)
}

// IsStatus reports whether err is an APIError with the given status.
func IsStatus(err error, status int) bool {
	ae, ok := err.(*APIError)
	return ok && ae.Status == status
}

// Artifact is the upload response.
type Artifact struct {
	ContentHash string `json:"contentHash"`
	StorageURI  string `json:"storageUri"`
	Size        int64  `json:"size"`
}

// UploadArtifact stores bytes and returns the content-addressed identity.
func (c *Client) UploadArtifact(ctx context.Context, kind string, data []byte) (Artifact, error) {
	var out Artifact
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/rm/v1/artifacts?kind="+url.QueryEscape(kind), bytes.NewReader(data))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	res, err := c.HTTP.Do(req)
	if err != nil {
		return out, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusCreated && res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
		return out, fmt.Errorf("upload artifact: %s: %s", res.Status, b)
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return out, err
	}
	return out, nil
}

// ExecutorRef identifies one executor asset.
type ExecutorRef struct {
	ID  string `json:"id"`
	Rev int    `json:"rev"`
}

// PublishExecutor registers an ext.* archive asset (idempotent on 409).
func (c *Client) PublishExecutor(ctx context.Context, id string, rev int, contentHash string) error {
	body := map[string]any{"id": id, "rev": rev, "contentHash": contentHash, "format": "archive"}
	err := c.machine(http.MethodPost, "/executors", body, nil)
	if err != nil && IsStatus(err, http.StatusConflict) {
		return nil
	}
	return err
}

// PinPack enables one pack rev. The Engine may reject with no-admitted-edge;
// the returned proposed edges let the demo admit them as a human publisher.
func (c *Client) PinPack(ctx context.Context, id string, rev int) error {
	body := map[string]any{"pinnedRev": rev, "enabled": true, "updatedBy": "relando-demo"}
	return c.operator(http.MethodPut, "/extensions/"+url.PathEscape(id)+"/pin", body, nil)
}

// AdmitProvider admits one parameter/provider edge proposed by a pack.
func (c *Client) AdmitProvider(ctx context.Context, parameterID string, schemaVersion int, packID string, rev int) error {
	path := fmt.Sprintf("/catalog/providers/%s/%d/%s/%d/transition",
		url.PathEscape(parameterID), schemaVersion, url.PathEscape(packID), rev)
	return c.operator(http.MethodPost, path, map[string]string{"action": "admit"}, nil)
}

// ProposedEdges extracts the no-admitted-edge proposal from a pin error.
func ProposedEdges(err error) []Edge {
	ae, ok := err.(*APIError)
	if !ok {
		return nil
	}
	var doc struct {
		Code     string `json:"code"`
		Proposed []Edge `json:"proposed"`
	}
	if json.Unmarshal([]byte(ae.Body), &doc) != nil || doc.Code != "no-admitted-edge" {
		return nil
	}
	return doc.Proposed
}

// Edge is one proposed parameter/provider admission edge.
type Edge struct {
	ParameterID   string `json:"parameterId"`
	SchemaVersion int    `json:"schemaVersion"`
}

// CatalogEntry is the publish shape the demo uses.
type CatalogEntry struct {
	EntryID       string          `json:"entryId"`
	Rev           int             `json:"rev"`
	Family        string          `json:"family"`
	WhenDoc       json.RawMessage `json:"whenDoc"`
	RequiresDoc   json.RawMessage `json:"requiresDoc,omitempty"`
	AdvancesDoc   json.RawMessage `json:"advancesDoc,omitempty"`
	SchemaVersion int             `json:"schemaVersion,omitempty"`
	OfferMode     string          `json:"offerMode,omitempty"`
	StartMode     string          `json:"startMode"`
	Priority      int             `json:"priority,omitempty"`
	ExecutorRef   ExecutorRef     `json:"executorRef"`
	ParamsDoc     json.RawMessage `json:"paramsDoc,omitempty"`
	ArtifactURI   string          `json:"artifactUri,omitempty"`
	ContentHash   string          `json:"contentHash,omitempty"`
	PublishedBy   string          `json:"publishedBy,omitempty"`
}

// PublishEntry publishes one immutable revision (idempotent on 409).
func (c *Client) PublishEntry(ctx context.Context, entry CatalogEntry) error {
	err := c.operator(http.MethodPost, "/catalog/entries", entry, nil)
	if err != nil && IsStatus(err, http.StatusConflict) {
		return nil
	}
	return err
}

// ListCatalog returns the current catalog rows.
func (c *Client) ListCatalog(ctx context.Context) ([]CatalogEntry, error) {
	var rows []CatalogEntry
	if err := c.machine(http.MethodGet, "/catalog/entries", nil, &rows); err != nil {
		return nil, err
	}
	return rows, nil
}

// ReleaseCreate is the release body.
type ReleaseCreate struct {
	Label        string               `json:"label"`
	CreatedBy    string               `json:"createdBy,omitempty"`
	PolicyDoc    map[string]any       `json:"policyDoc,omitempty"`
	Requirements []ReleaseRequirement `json:"requirements"`
}

// ReleaseRequirement is one campaign piece.
type ReleaseRequirement struct {
	CatalogEntryID *string         `json:"catalogEntryId,omitempty"`
	PredicateDoc   json.RawMessage `json:"predicateDoc,omitempty"`
	Label          string          `json:"label,omitempty"`
}

// OpenRelease creates a release and returns its id.
func (c *Client) OpenRelease(ctx context.Context, body ReleaseCreate) (string, error) {
	var out struct {
		ReleaseID string `json:"releaseId"`
	}
	if err := c.operator(http.MethodPost, "/releases", body, &out); err != nil {
		return "", err
	}
	if out.ReleaseID == "" {
		return "", fmt.Errorf("open release: empty releaseId")
	}
	return out.ReleaseID, nil
}

// CloseRelease closes an open release.
func (c *Client) CloseRelease(ctx context.Context, id string) error {
	return c.operator(http.MethodPost, "/releases/"+url.PathEscape(id)+"/close", nil, nil)
}

// Endpoint is one host endpoint in ObservedState.
type Endpoint struct {
	EndpointID string `json:"endpointId"`
	Kind       string `json:"kind"`
	Scope      string `json:"scope,omitempty"`
}

// AppliedEntry is one applied catalog revision.
type AppliedEntry struct {
	EntryID     string `json:"entryId"`
	Rev         int    `json:"rev"`
	ContentHash string `json:"contentHash,omitempty"`
	AppliedAt   string `json:"appliedAt,omitempty"`
	Source      string `json:"source,omitempty"`
}

// KnownParameter is one (id, schemaVersion) contract the host can resolve.
type KnownParameter struct {
	ID            string `json:"id"`
	SchemaVersion int    `json:"schemaVersion"`
}

// KnownParameters is the v3 per-parameter fence projection.
type KnownParameters struct {
	Parameters []KnownParameter `json:"parameters"`
	Truncated  bool             `json:"truncated,omitempty"`
}

// ObservedState is the host report.
type ObservedState struct {
	ReportedAt        string           `json:"reportedAt"`
	Dimensions        map[string]any   `json:"dimensions,omitempty"`
	AppliedEntries    []AppliedEntry   `json:"appliedEntries,omitempty"`
	JournalSource     string           `json:"journalSource,omitempty"`
	ProbeAPI          int              `json:"probeApi,omitempty"`
	VocabularyVersion string           `json:"vocabularyVersion,omitempty"`
	KnownParameters   *KnownParameters `json:"knownParameters,omitempty"`
	Platform          string           `json:"platform,omitempty"`
	Endpoints         []Endpoint       `json:"endpoints,omitempty"`
}

// PutState reports ObservedState for a host.
func (c *Client) PutState(ctx context.Context, hostID string, state ObservedState) error {
	return c.machine(http.MethodPut, "/hosts/"+url.PathEscape(hostID)+"/state", state, nil)
}

// Observation is one parameter observation.
type Observation struct {
	HostID        string `json:"hostId,omitempty"`
	EndpointID    string `json:"endpointId,omitempty"`
	ParameterID   string `json:"parameterId"`
	SchemaVersion int    `json:"schemaVersion"`
	Value         any    `json:"value,omitempty"`
	ObservedAt    string `json:"observedAt"`
	Status        string `json:"status"`
	ProviderRef   string `json:"providerRef,omitempty"`
}

// ObservationReport is the probe result report.
type ObservationReport struct {
	HostID            string        `json:"hostId,omitempty"`
	LockDigest        string        `json:"lockDigest,omitempty"`
	ProbeAPI          int           `json:"probeApi,omitempty"`
	VocabularyVersion string        `json:"vocabularyVersion,omitempty"`
	Observations      []Observation `json:"observations"`
}

// ObservationResponse is the accepted/rejected summary.
type ObservationResponse struct {
	Accepted int `json:"accepted"`
	Rejected []struct {
		ParameterID string `json:"parameterId"`
		EndpointID  string `json:"endpointId"`
		Code        string `json:"code"`
		Detail      string `json:"detail"`
	} `json:"rejected"`
}

// ReportObservations posts the probe report.
func (c *Client) ReportObservations(ctx context.Context, hostID string, report ObservationReport) (ObservationResponse, error) {
	var out ObservationResponse
	err := c.machine(http.MethodPost, "/hosts/"+url.PathEscape(hostID)+"/observations", report, &out)
	return out, err
}

// ProbeRequest is one Engine probe request.
type ProbeRequest struct {
	ParameterID    string `json:"parameterId"`
	SchemaVersion  int    `json:"schemaVersion"`
	ProviderRef    string `json:"providerRef"`
	EndpointID     string `json:"endpointId"`
	Placement      string `json:"placement"`
	ContractDigest string `json:"contractDigest"`
}

// ProbePlan is the per-host probe request set.
type ProbePlan struct {
	SchemaVersion     int            `json:"schemaVersion"`
	VocabularyVersion string         `json:"vocabularyVersion"`
	LockDigest        string         `json:"lockDigest"`
	HostID            string         `json:"hostId"`
	Requests          []ProbeRequest `json:"requests"`
	Digest            string         `json:"digest"`
}

// CollectionRequirement is one missing/stale/error input.
type CollectionRequirement struct {
	ID          string   `json:"id"`
	ParameterID string   `json:"parameterId"`
	EndpointID  string   `json:"endpointId"`
	ProviderRef string   `json:"providerRef"`
	Reason      string   `json:"reason"`
	Detail      string   `json:"detail"`
	Blocks      []string `json:"blocks"`
}

// CollectionState is the read-only collection projection.
type CollectionState struct {
	State        string                  `json:"state"`
	Digest       string                  `json:"digest"`
	Requirements []CollectionRequirement `json:"requirements"`
}

// InstallJobRef is one non-terminal install job.
type InstallJobRef struct {
	JobID     string `json:"jobId"`
	HostID    string `json:"hostId"`
	EntryID   string `json:"entryId"`
	Rev       int    `json:"rev"`
	State     string `json:"state"`
	ReleaseID string `json:"releaseId,omitempty"`
}

// Due is the subset of /due the demo uses.
type Due struct {
	SchemaVersion     int               `json:"schemaVersion"`
	Plan              []json.RawMessage `json:"plan"`
	PlanDigest        string            `json:"planDigest"`
	PlanNeedsConfirm  bool              `json:"planNeedsConfirm"`
	Ineligible        []json.RawMessage `json:"ineligible"`
	InstallJobs       []InstallJobRef   `json:"installJobs"`
	ProbePlan         *ProbePlan        `json:"probePlan"`
	Collection        *CollectionState  `json:"collection"`
	SupplyLockDigest  string            `json:"supplyLockDigest"`
	VocabularyVersion string            `json:"vocabularyVersion"`
	ReleaseID         string            `json:"releaseId"`
}

// Due fetches the host's plan bundle.
func (c *Client) Due(ctx context.Context, hostID string) (Due, error) {
	var out Due
	err := c.machine(http.MethodGet, "/hosts/"+url.PathEscape(hostID)+"/due", nil, &out)
	return out, err
}

// FleetRow is the FleetView projection the demo renders.
type FleetRow struct {
	HostID                 string `json:"hostId"`
	State                  string `json:"state"`
	Reason                 string `json:"reason"`
	PlanLen                int    `json:"planLen"`
	PlanDigest             string `json:"planDigest"`
	PlanNeedsConfirm       bool   `json:"planNeedsConfirm"`
	LastSeenAt             string `json:"lastSeenAt"`
	Collecting             bool   `json:"collecting"`
	CollectionState        string `json:"collectionState"`
	CollectionRequirements int    `json:"collectionRequirements"`
	CollectingEntries      int    `json:"collectingEntries"`
	NextAction             string `json:"nextAction"`
	NextActionReason       string `json:"nextActionReason"`
	PolicyReason           string `json:"policyReason"`
	Liveness               string `json:"liveness"`
	StateSince             string `json:"stateSince"`
}

// Fleet is the FleetSnapshot.
type Fleet struct {
	Hosts []FleetRow `json:"hosts"`
	At    string     `json:"at"`
}

// GetFleet fetches the release-scoped fleet view.
func (c *Client) GetFleet(ctx context.Context, releaseID string) (Fleet, error) {
	var out Fleet
	path := "/fleet"
	if releaseID != "" {
		path += "?releaseId=" + url.QueryEscape(releaseID)
	}
	err := c.machine(http.MethodGet, path, nil, &out)
	return out, err
}

// ParameterCoverage is one /parameters row.
type ParameterCoverage struct {
	ParameterID   string `json:"parameterId"`
	SchemaVersion int    `json:"schemaVersion"`
	EndpointID    string `json:"endpointId"`
	Status        string `json:"status"`
	Value         any    `json:"value"`
	ProviderRef   string `json:"providerRef"`
	Known         *bool  `json:"known"`
}

// Parameters is the host coverage response.
type Parameters struct {
	HostID     string              `json:"hostId"`
	Parameters []ParameterCoverage `json:"parameters"`
}

// GetParameters fetches host parameter coverage for a release.
func (c *Client) GetParameters(ctx context.Context, hostID, releaseID string) (Parameters, error) {
	var out Parameters
	path := "/hosts/" + url.PathEscape(hostID) + "/parameters"
	if releaseID != "" {
		path += "?release=" + url.QueryEscape(releaseID)
	}
	err := c.machine(http.MethodGet, path, nil, &out)
	return out, err
}

// History is the host history response subset.
type History struct {
	HostID      string            `json:"hostId"`
	InstallJobs []json.RawMessage `json:"installJobs"`
	Events      []json.RawMessage `json:"events"`
}

// GetHistory fetches host install jobs and audit events.
func (c *Client) GetHistory(ctx context.Context, hostID string) (History, error) {
	var out History
	err := c.machine(http.MethodGet, "/hosts/"+url.PathEscape(hostID)+"/history", nil, &out)
	return out, err
}

// BatchConfirmRequest is the O1 batch confirm body.
type BatchConfirmRequest struct {
	HostIDs         []string          `json:"hostIds"`
	ExpectedDigests map[string]string `json:"expectedDigests,omitempty"`
	DryRun          bool              `json:"dryRun,omitempty"`
	IdempotencyKey  string            `json:"idempotencyKey,omitempty"`
}

// BatchConfirmSkip is one skipped host with a closed reason.
type BatchConfirmSkip struct {
	HostID         string `json:"hostId"`
	Reason         string `json:"reason"`
	CurrentDigest  string `json:"currentDigest"`
	ExpectedDigest string `json:"expectedDigest"`
	Detail         string `json:"detail"`
}

// BatchConfirmCandidate is one confirmable host in a dry run.
type BatchConfirmCandidate struct {
	HostID     string `json:"hostId"`
	PlanDigest string `json:"planDigest"`
	PlanLen    int    `json:"planLen"`
	ReleaseID  string `json:"releaseId"`
}

// BatchConfirmResponse is the O1 batch confirm result.
type BatchConfirmResponse struct {
	BatchID          string                  `json:"batchId"`
	ConfirmedHosts   []string                `json:"confirmedHosts"`
	JobsQueued       int64                   `json:"jobsQueued"`
	Skipped          []BatchConfirmSkip      `json:"skipped"`
	Confirmable      []BatchConfirmCandidate `json:"confirmable"`
	DryRun           bool                    `json:"dryRun"`
	IdempotentReplay bool                    `json:"idempotentReplay"`
}

// ConfirmBatch confirms or preflights a set of hosts.
func (c *Client) ConfirmBatch(ctx context.Context, body BatchConfirmRequest) (BatchConfirmResponse, error) {
	var out BatchConfirmResponse
	err := c.operator(http.MethodPost, "/fleet/confirm", body, &out)
	return out, err
}

// TransitionJob moves one install job. The transition id is the idempotency key.
func (c *Client) TransitionJob(ctx context.Context, hostID, jobID, transitionID, toState string, exitCode *int, errMsg string) error {
	body := map[string]any{"toState": toState, "transitionId": transitionID}
	if exitCode != nil {
		body["exitCode"] = *exitCode
	}
	if errMsg != "" {
		body["error"] = errMsg
	}
	return c.machine(http.MethodPost, "/hosts/"+url.PathEscape(hostID)+"/jobs/"+url.PathEscape(jobID)+"/transitions", body, nil)
}

// Release is the release detail subset.
type Release struct {
	ReleaseID string `json:"releaseId"`
	Label     string `json:"label"`
	ClosedAt  string `json:"closedAt"`
}

// GetRelease fetches a release by id.
func (c *Client) GetRelease(ctx context.Context, id string) (Release, error) {
	var out Release
	err := c.machine(http.MethodGet, "/releases/"+url.PathEscape(id), nil, &out)
	return out, err
}

// ListReleases returns the release summaries.
func (c *Client) ListReleases(ctx context.Context) ([]Release, error) {
	var out []Release
	err := c.machine(http.MethodGet, "/releases", nil, &out)
	return out, err
}
