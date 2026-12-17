package engineclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fatterdev/relando/agent/internal/vocabulary"
	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/packsig"
	"github.com/fatterdev/relando/pkg/supply"
)

type Client struct {
	BaseURL string
	HTTP    *http.Client

	mu     sync.RWMutex
	apiKey string
}

func New(baseURL, apiKey string) *Client {
	hc := &http.Client{
		Timeout: 60 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			// Never leak Bearer ENGINE_API_KEY across origins (e.g. 307 redirect to presigned S3).
			if len(via) > 0 && !sameOriginURL(req.URL, via[0].URL) {
				req.Header.Del("Authorization")
			}
			return nil
		},
	}
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), apiKey: apiKey, HTTP: hc}
}

// SetAPIKey atomically replaces the Bearer credential (used by key rotation).
func (c *Client) SetAPIKey(key string) {
	c.mu.Lock()
	c.apiKey = key
	c.mu.Unlock()
}

// APIKey returns the current Bearer credential.
func (c *Client) APIKey() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.apiKey
}

func sameOriginURL(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func (c *Client) isEngineOrigin(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	base, err := url.Parse(c.BaseURL)
	if err != nil {
		return false
	}
	return sameOriginURL(u, base)
}

type ExecutorRef struct {
	ID  string `json:"id"`
	Rev int    `json:"rev"`
}

type CatalogEntry struct {
	EntryID       string          `json:"entryId"`
	Rev           int             `json:"rev"`
	Family        string          `json:"family"`
	WhenDoc       json.RawMessage `json:"whenDoc"`
	RequiresDoc   json.RawMessage `json:"requiresDoc"`
	AdvancesDoc   json.RawMessage `json:"advancesDoc"`
	OfferMode     string          `json:"offerMode"`
	StartMode     string          `json:"startMode"`
	Priority      int             `json:"priority"`
	ExecutorRef   ExecutorRef     `json:"executorRef"`
	ParamsDoc     json.RawMessage `json:"paramsDoc"`
	Replaces      []string        `json:"replaces"`
	ArtifactURI   *string         `json:"artifactUri"`
	ContentHash   *string         `json:"contentHash"`
	SchemaVersion int             `json:"schemaVersion"`
}

type DueBundle struct {
	SchemaVersion         int                     `json:"schemaVersion"`
	Plan                  []matcher.Entry         `json:"plan"`
	PlanDigest            string                  `json:"planDigest"`
	ConfirmedPlanDigest   *string                 `json:"confirmedPlanDigest"`
	ConfirmedSupplyDigest *string                 `json:"confirmedSupplyDigest"`
	PlanNeedsConfirm      bool                    `json:"planNeedsConfirm"`
	CampaignEntryIDs      []string                `json:"campaignEntryIds"`
	Ineligible            []matcher.Ineligible    `json:"ineligible"`
	InstallJobs           []map[string]any        `json:"installJobs"`
	OpsJobs               []map[string]any        `json:"opsJobs"`
	EnabledPacks          []EnabledPack           `json:"enabledPacks"`
	ProbePlan             *supply.ProbePlan       `json:"probePlan"`
	Collection            *supply.CollectionState `json:"collection"`
	SupplyLockDigest      string                  `json:"supplyLockDigest"`
	VocabularyVersion     string                  `json:"vocabularyVersion"`
	// Vocabulary is the additive serving-revision identity (C5 M6). It is
	// informational: the probe plan pins the floor compatibility identity and
	// each probe request pins its contract digest.
	Vocabulary *VocabularyInfo `json:"vocabulary,omitempty"`
}

// VocabularyInfo is the /due vocabulary block: which catalog revision produced
// the plan. Revision and Digest are the same content digest in v1; Source is
// `control-plane` or `floor`.
type VocabularyInfo struct {
	Revision     string `json:"revision"`
	Digest       string `json:"digest"`
	Source       string `json:"source"`
	FloorVersion string `json:"floorVersion"`
}

// EnabledPack is a Gallery-enabled extension pin from /due.
type EnabledPack struct {
	ID          string        `json:"id"`
	Rev         int           `json:"rev"`
	ContentHash string        `json:"contentHash,omitempty"`
	Provides    *PackProvides `json:"provides,omitempty"`
	// Signature and SigningKeyID are the pinned rev's detached pack signature
	// (ADR-0010 §10, F3). Absent for unsigned packs.
	Signature    *packsig.Signature `json:"signature,omitempty"`
	SigningKeyID string             `json:"signingKeyId,omitempty"`
}

// PackProvides is the /due projection of what an enabled pack provides
// (ADR-0010 §8). Field names are part of the Agent contract.
type PackProvides struct {
	Handlers  []HandlerDecl  `json:"handlers"`
	Ops       []OpDecl       `json:"ops"`
	Executors []ExecutorDecl `json:"executors"`
	Probes    []ProbeDecl    `json:"probes"`
}

// HandlerDecl is the /due projection of one handler declared by a pack.
type HandlerDecl struct {
	ID           string            `json:"id"`
	Op           string            `json:"op"`
	Match        map[string]string `json:"match"`
	Capabilities []string          `json:"capabilities"`
}

// OpDecl is the /due projection of one extension op declared by a pack.
type OpDecl struct {
	ID           string   `json:"id"`
	Capabilities []string `json:"capabilities"`
}

// ExecutorDecl is the /due projection of one executor engine declared by a
// pack.
type ExecutorDecl struct {
	ID           string          `json:"id"`
	Capabilities []string        `json:"capabilities"`
	Requires     []ParameterDecl `json:"requires,omitempty"`
	Produces     []ParameterDecl `json:"produces,omitempty"`
}

// ParameterDecl is the /due projection of one parameter edge.
type ParameterDecl struct {
	ID            string   `json:"id"`
	SchemaVersion int      `json:"schemaVersion"`
	EndpointKinds []string `json:"endpointKinds,omitempty"`
	Type          string   `json:"type,omitempty"`
	Optional      bool     `json:"optional,omitempty"`
}

// ProbeDecl is the /due projection of one declarative probe declaration.
type ProbeDecl struct {
	Parameter    string   `json:"parameter"`
	Kind         string   `json:"kind"`
	EndpointKind string   `json:"endpointKind,omitempty"`
	Platforms    []string `json:"platforms,omitempty"`
	Capabilities []string `json:"capabilities"`
	Placement    string   `json:"placement,omitempty"`
}

func (c *Client) PutState(ctx context.Context, hostID string, state any) error {
	body, err := json.Marshal(state)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.BaseURL+"/api/rm/v1/hosts/"+url.PathEscape(hostID)+"/state", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c.auth(req)
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNoContent && res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
		return fmt.Errorf("put state: %s: %s", res.Status, b)
	}
	return nil
}

func (c *Client) GetDue(ctx context.Context, hostID string) (DueBundle, error) {
	var out DueBundle
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/api/rm/v1/hosts/"+url.PathEscape(hostID)+"/due", nil)
	if err != nil {
		return out, err
	}
	c.auth(req)
	res, err := c.HTTP.Do(req)
	if err != nil {
		return out, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
		return out, fmt.Errorf("get due: %s: %s", res.Status, b)
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return out, err
	}
	return out, nil
}

// PostObservations posts the probe observation report (D6). A non-2xx response
// is fail-closed: the caller must not plan on unreported observations.
func (c *Client) PostObservations(ctx context.Context, hostID string, report supply.ObservationReport) (supply.ObservationReportResponse, error) {
	var out supply.ObservationReportResponse
	body, err := json.Marshal(report)
	if err != nil {
		return out, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/rm/v1/hosts/"+url.PathEscape(hostID)+"/observations", bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	c.auth(req)
	res, err := c.HTTP.Do(req)
	if err != nil {
		return out, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
		return out, fmt.Errorf("post observations: %s: %s", res.Status, b)
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return out, err
	}
	return out, nil
}

func (c *Client) ListCatalog(ctx context.Context, family string) ([]CatalogEntry, error) {
	u := c.BaseURL + "/api/rm/v1/catalog/entries"
	if family != "" {
		u += "?family=" + url.QueryEscape(family)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	c.auth(req)
	res, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
		return nil, fmt.Errorf("list catalog: %s: %s", res.Status, b)
	}
	var rows []CatalogEntry
	if err := json.NewDecoder(res.Body).Decode(&rows); err != nil {
		return nil, err
	}
	return rows, nil
}

// ConfirmPlan confirms the host's current gated plan by planDigest (lab AGENT_AUTO_CONFIRM helper).
func (c *Client) ConfirmPlan(ctx context.Context, hostID, planDigest string) error {
	body, _ := json.Marshal(map[string]string{"planDigest": planDigest})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/rm/v1/hosts/"+url.PathEscape(hostID)+"/plan/confirm", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c.auth(req)
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
		return fmt.Errorf("confirm plan: %s: %s", res.Status, b)
	}
	return nil
}

func (c *Client) ConfirmJob(ctx context.Context, hostID, jobID string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/rm/v1/hosts/"+url.PathEscape(hostID)+"/jobs/"+url.PathEscape(jobID)+"/confirm", nil)
	if err != nil {
		return err
	}
	c.auth(req)
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
		return fmt.Errorf("confirm: %s: %s", res.Status, b)
	}
	return nil
}

// HostKeyRotation is the Engine response for a host-key rotation.
type HostKeyRotation struct {
	KeyID         string    `json:"keyId"`
	HostID        string    `json:"hostId"`
	Token         string    `json:"token"`
	CreatedAt     time.Time `json:"createdAt"`
	GraceSeconds  int       `json:"graceSeconds"`
	RetiredKeyIDs []string  `json:"retiredKeyIds"`
}

// RotateHostKey asks the Engine to rotate this host's machine credential. The
// caller must persist the returned token before the grace window expires.
func (c *Client) RotateHostKey(ctx context.Context, hostID string, graceSeconds int) (HostKeyRotation, error) {
	var out HostKeyRotation
	body, _ := json.Marshal(map[string]int{"graceSeconds": graceSeconds})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.BaseURL+"/api/rm/v1/hosts/"+url.PathEscape(hostID)+"/keys/rotate", bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	c.auth(req)
	res, err := c.HTTP.Do(req)
	if err != nil {
		return out, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
		return out, fmt.Errorf("rotate host key: %s: %s", res.Status, b)
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return out, err
	}
	if out.Token == "" || out.KeyID == "" {
		return out, fmt.Errorf("rotate host key: incomplete response")
	}
	return out, nil
}

// PostHealth sends the O5 heartbeat. It is best-effort by contract: the caller
// logs and retries on the next interval, never blocking the execution path.
func (c *Client) PostHealth(ctx context.Context, hostID string, snap any) error {
	body, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.BaseURL+"/api/rm/v1/hosts/"+url.PathEscape(hostID)+"/health", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c.auth(req)
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
		return fmt.Errorf("post health: %s: %s", res.Status, b)
	}
	return nil
}

// PostJobProgress reports step-level progress for one InstallJob.
func (c *Client) PostJobProgress(ctx context.Context, hostID, jobID string, stepIndex, stepTotal int, label string, pct *int) error {
	payload := map[string]any{
		"stepIndex": stepIndex,
		"stepTotal": stepTotal,
		"label":     label,
		"at":        time.Now().UTC(),
	}
	if pct != nil {
		payload["pct"] = *pct
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	u := fmt.Sprintf("%s/api/rm/v1/hosts/%s/jobs/%s/progress",
		c.BaseURL, url.PathEscape(hostID), url.PathEscape(jobID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c.auth(req)
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
		return fmt.Errorf("post progress: %s: %s", res.Status, b)
	}
	return nil
}

// TransitionJob reports an idempotent InstallJob state transition (installing, succeeded, failed) to the Engine.
func (c *Client) TransitionJob(ctx context.Context, hostID, jobID, transitionID, toState string, exitCode *int, rebootPending bool, errMsg string) error {
	return c.TransitionJobWithCompensation(ctx, hostID, jobID, transitionID, toState, exitCode, rebootPending, errMsg, "", "")
}

// TransitionJobWithCompensation is TransitionJob plus the O6 compensation
// evidence fields. Empty compensation fields keep the pre-O6 payload shape.
func (c *Client) TransitionJobWithCompensation(ctx context.Context, hostID, jobID, transitionID, toState string, exitCode *int, rebootPending bool, errMsg, compensationStatus, compensationEvidenceURI string) error {
	payload := map[string]any{
		"toState":       toState,
		"transitionId":  transitionID,
		"rebootPending": rebootPending,
	}
	if exitCode != nil {
		payload["exitCode"] = *exitCode
	}
	if errMsg != "" {
		payload["error"] = errMsg
	}
	if compensationStatus != "" {
		payload["compensationStatus"] = compensationStatus
		payload["compensationEvidenceUri"] = compensationEvidenceURI
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	u := fmt.Sprintf("%s/api/rm/v1/hosts/%s/jobs/%s/transitions",
		c.BaseURL, url.PathEscape(hostID), url.PathEscape(jobID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	c.auth(req)
	req.Header.Set("Content-Type", "application/json")
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
		return fmt.Errorf("job transition: %s: %s", res.Status, b)
	}
	return nil
}

// UploadEvidence uploads bounded OpsJob stdout/stderr evidence to POST /artifacts?kind=other
// and returns the canonical downloadUri (or storageUri fallback).
func (c *Client) UploadEvidence(ctx context.Context, data []byte) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/rm/v1/artifacts?kind=other", bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	c.auth(req)
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	res, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
		return "", fmt.Errorf("upload evidence: %s: %s", res.Status, b)
	}
	var out struct {
		DownloadURI string `json:"downloadUri"`
		StorageURI  string `json:"storageUri"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return "", err
	}
	if out.DownloadURI != "" {
		return out.DownloadURI, nil
	}
	return out.StorageURI, nil
}

// TransitionOps reports OpsJob state to the Engine (ADR-0004).
func (c *Client) TransitionOps(ctx context.Context, opsID, toState, evidenceURI string) error {
	return c.TransitionOpsWithPhase(ctx, opsID, toState, evidenceURI, "")
}

// TransitionOpsWithPhase is TransitionOps plus the O6 self-update phase.
func (c *Client) TransitionOpsWithPhase(ctx context.Context, opsID, toState, evidenceURI, phase string) error {
	payload := map[string]any{
		"toState":     toState,
		"evidenceUri": evidenceURI,
	}
	if phase != "" {
		payload["phase"] = phase
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/rm/v1/ops/"+url.PathEscape(opsID)+"/transition", bytes.NewReader(body))
	if err != nil {
		return err
	}
	c.auth(req)
	req.Header.Set("Content-Type", "application/json")
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
		return fmt.Errorf("ops transition: %s: %s", res.Status, b)
	}
	return nil
}

// DownloadArtifact GETs uri (resolving s3:// or relative paths to the canonical Engine artifact endpoint),
// attaches Authorization ONLY when talking to BaseURL origin (stripping it on cross-origin 307 redirects),
// writes destPath atomically, and verifies sha256 hex equals expectedHash.
func (c *Client) DownloadArtifact(ctx context.Context, uri, expectedHash, destPath string) error {
	downloadURL, err := c.resolveURI(uri, expectedHash)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return err
	}
	if c.isEngineOrigin(downloadURL) {
		c.auth(req)
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
		return fmt.Errorf("download artifact: %s: %s", res.Status, b)
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return err
	}
	tmpPath := destPath + ".part"
	f, err := os.Create(tmpPath)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(f, h), res.Body)
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return closeErr
	}
	if expectedHash != "" {
		got := hex.EncodeToString(h.Sum(nil))
		if !strings.EqualFold(got, expectedHash) {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("artifact hash mismatch: got %s want %s", got, expectedHash)
		}
	}
	return os.Rename(tmpPath, destPath)
}

func (c *Client) resolveURI(uri, expectedHash string) (string, error) {
	uri = strings.TrimSpace(uri)
	if uri == "" && expectedHash != "" {
		return fmt.Sprintf("%s/api/rm/v1/artifacts/%s/blob", c.BaseURL, url.PathEscape(strings.ToLower(expectedHash))), nil
	}
	if uri == "" {
		return "", fmt.Errorf("empty artifact uri")
	}
	// Map legacy s3://bucket/objects/<hash> URIs to the canonical authenticated Engine endpoint.
	if strings.HasPrefix(strings.ToLower(uri), "s3://") {
		hash := strings.TrimSpace(expectedHash)
		if hash == "" {
			if idx := strings.LastIndex(uri, "/"); idx >= 0 && idx+1 < len(uri) {
				hash = uri[idx+1:]
			}
		}
		if hash == "" {
			return "", fmt.Errorf("cannot resolve s3:// uri %q without contentHash", uri)
		}
		return fmt.Sprintf("%s/api/rm/v1/artifacts/%s/blob", c.BaseURL, url.PathEscape(strings.ToLower(hash))), nil
	}
	u, err := url.Parse(uri)
	if err != nil {
		return "", err
	}
	if u.IsAbs() {
		if u.Scheme != "http" && u.Scheme != "https" {
			return "", fmt.Errorf("unsupported artifact uri scheme %q (fail-closed)", u.Scheme)
		}
		return uri, nil
	}
	base := strings.TrimRight(c.BaseURL, "/")
	if strings.HasPrefix(uri, "/") {
		return base + uri, nil
	}
	return base + "/" + uri, nil
}

func (c *Client) auth(req *http.Request) {
	if key := c.APIKey(); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
}

// ExecutorMeta is the registry row returned by GET /executors/{id}/revs/{rev}.
type ExecutorMeta struct {
	ID          string `json:"id"`
	Rev         int    `json:"rev"`
	ContentHash string `json:"contentHash"`
	Format      string `json:"format"`
}

// GetExecutor resolves executor id+rev to a content hash.
func (c *Client) GetExecutor(ctx context.Context, id string, rev int) (ExecutorMeta, error) {
	var out ExecutorMeta
	u := fmt.Sprintf("%s/api/rm/v1/executors/%s/revs/%d", c.BaseURL, url.PathEscape(id), rev)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return out, err
	}
	c.auth(req)
	res, err := c.HTTP.Do(req)
	if err != nil {
		return out, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
		return out, fmt.Errorf("get executor: %s: %s", res.Status, b)
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return out, err
	}
	return out, nil
}

// GetArtifactBytes downloads content-addressed bytes by hash (supporting both direct stream and 307 presign redirect).
func (c *Client) GetArtifactBytes(ctx context.Context, contentHash string) ([]byte, error) {
	u := fmt.Sprintf("%s/api/rm/v1/artifacts/%s/blob", c.BaseURL, url.PathEscape(strings.ToLower(strings.TrimSpace(contentHash))))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	c.auth(req)
	res, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
		return nil, fmt.Errorf("get artifact: %s: %s", res.Status, b)
	}
	return io.ReadAll(res.Body)
}

// FetchVocabulary retrieves a signed vocabulary document by digest. The caller
// verifies the signature and digest; this method only transports bytes.
func (c *Client) FetchVocabulary(ctx context.Context, digest string) (vocabulary.Document, error) {
	var out vocabulary.Document
	u := c.BaseURL + "/api/rm/v1/vocabulary/" + url.PathEscape(strings.ToLower(strings.TrimSpace(digest)))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return out, err
	}
	c.auth(req)
	res, err := c.HTTP.Do(req)
	if err != nil {
		return out, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
		return out, fmt.Errorf("get vocabulary: %s: %s", res.Status, b)
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return out, err
	}
	return out, nil
}

func ToMatcherEntries(rows []CatalogEntry) ([]matcher.Entry, error) {
	out := make([]matcher.Entry, 0, len(rows))
	for _, r := range rows {
		offer, start := r.OfferMode, r.StartMode
		if offer == "" {
			offer = "always"
		}
		if start == "" {
			start = "unattended"
		}
		// Refuse a grammar newer than this Agent understands before parsing it.
		// BuildPlan turns the entry into an ineligible reason instead of
		// failing the whole catalog or evaluating unknown nodes.
		if err := matcher.ValidatePredicateVersion(r.SchemaVersion); err != nil {
			out = append(out, matcher.Entry{
				ID: r.EntryID, Family: r.Family, Rev: r.Rev, Priority: r.Priority,
				Offer: offer, Start: start, Replaces: r.Replaces,
				SchemaVersion: r.SchemaVersion,
			})
			continue
		}
		var when, req matcher.PredicateDoc
		if len(r.WhenDoc) > 0 && string(r.WhenDoc) != "null" {
			if err := json.Unmarshal(r.WhenDoc, &when); err != nil {
				return nil, fmt.Errorf("%s whenDoc: %w", r.EntryID, err)
			}
		}
		// Fail closed (P9): malformed docs must never degrade into empty
		// (vacuously true) predicates.
		if len(r.RequiresDoc) > 0 && string(r.RequiresDoc) != "null" {
			if err := json.Unmarshal(r.RequiresDoc, &req); err != nil {
				return nil, fmt.Errorf("%s requiresDoc: %w", r.EntryID, err)
			}
		}
		var adv map[string]any
		if len(r.AdvancesDoc) > 0 && string(r.AdvancesDoc) != "null" {
			if err := json.Unmarshal(r.AdvancesDoc, &adv); err != nil {
				return nil, fmt.Errorf("%s advancesDoc: %w", r.EntryID, err)
			}
		}
		var params map[string]any
		if len(r.ParamsDoc) > 0 && string(r.ParamsDoc) != "null" {
			if err := json.Unmarshal(r.ParamsDoc, &params); err != nil {
				return nil, fmt.Errorf("%s paramsDoc: %w", r.EntryID, err)
			}
		}
		e := matcher.Entry{
			ID: r.EntryID, Family: r.Family, Rev: r.Rev, Priority: r.Priority,
			When: when, Requires: req, Offer: offer, Start: start,
			Replaces: r.Replaces, Advances: adv,
			ExecutorID: r.ExecutorRef.ID, ExecutorRev: r.ExecutorRef.Rev, Params: params,
			SchemaVersion: r.SchemaVersion,
		}
		if r.ContentHash != nil {
			e.ContentHash = *r.ContentHash
		}
		if r.ArtifactURI != nil {
			e.ArtifactURI = *r.ArtifactURI
		}
		out = append(out, e)
	}
	return out, nil
}
