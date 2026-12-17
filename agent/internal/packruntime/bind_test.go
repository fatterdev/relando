package packruntime_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/fatterdev/relando/agent/internal/engineclient"
	"github.com/fatterdev/relando/agent/internal/packruntime"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

func TestResolveNoHandler(t *testing.T) {
	index := mustIndex(t, nil)
	_, err := index.Resolve("store_publish", map[string]any{"package": "pkg", "packageFormat": "declarative_model"}, allow())
	if err == nil {
		t.Fatal("expected fail-closed without a handler")
	}
	for _, want := range []string{`op "store_publish"`, "selector {packageFormat=declarative_model}", "no handler registered"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q must contain %q", err, want)
		}
	}
}

func TestResolveSingleHandler(t *testing.T) {
	index := mustIndex(t, []engineclient.EnabledPack{enabledPack("ext.a.pack", 2,
		[]engineclient.HandlerDecl{
			handlerDecl("publish", "store_publish", map[string]string{"packageFormat": "declarative_model"}, "store_exec"),
			handlerDecl("sync", "sync_tree", nil),
		})})
	handler, err := index.Resolve("store_publish",
		map[string]any{"package": "pkg", "packageFormat": "declarative_model"},
		allow(packmanifest.CapStoreExec))
	if err != nil {
		t.Fatal(err)
	}
	if handler.PackID != "ext.a.pack" || handler.PackRev != 2 || handler.HandlerID != "publish" {
		t.Fatalf("unexpected handler: %+v", handler)
	}
	if handler.String() != "ext.a.pack@2#publish" {
		t.Fatalf("handler string: %s", handler)
	}
}

func TestResolveSelectorRequiresExactString(t *testing.T) {
	// store_exec's selector is "dialect", which is not a required param, so the
	// required-param gate cannot mask the selector-matching behavior.
	index := mustIndex(t, []engineclient.EnabledPack{enabledPack("ext.a.pack", 1,
		[]engineclient.HandlerDecl{
			handlerDecl("exec", "store_exec", map[string]string{"dialect": "postgres"}),
		})})
	cases := []struct {
		name   string
		params map[string]any
	}{
		{name: "missing", params: map[string]any{"profile": "appdb", "statements": []any{}}},
		{name: "non-string", params: map[string]any{"profile": "appdb", "statements": []any{}, "dialect": 42}},
		{name: "different", params: map[string]any{"profile": "appdb", "statements": []any{}, "dialect": "mysql"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := index.Resolve("store_exec", tc.params, allow())
			if err == nil || !strings.Contains(err.Error(), "no handler registered") {
				t.Fatalf("expected no handler for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestResolveAmbiguousAcrossPacks(t *testing.T) {
	index := mustIndex(t, []engineclient.EnabledPack{
		enabledPack("ext.a.pack", 1, []engineclient.HandlerDecl{handlerDecl("publish-a", "store_publish", nil)}),
		enabledPack("ext.b.pack", 3, []engineclient.HandlerDecl{handlerDecl("publish-b", "store_publish", nil)}),
	})
	_, err := index.Resolve("store_publish", map[string]any{"package": "pkg", "packageFormat": "declarative_model"}, allow())
	if err == nil {
		t.Fatal("expected cross-pack ambiguity to fail closed")
	}
	for _, want := range []string{"ambiguous handler across packs", "ext.a.pack@1#publish-a", "ext.b.pack@3#publish-b"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q must contain %q", err, want)
		}
	}
}

func TestResolveSpecificityWithinPack(t *testing.T) {
	index := mustIndex(t, []engineclient.EnabledPack{enabledPack("ext.a.pack", 1,
		[]engineclient.HandlerDecl{
			handlerDecl("generic", "store_publish", map[string]string{"packageFormat": "declarative_model"}),
			handlerDecl("specific", "store_publish", map[string]string{"packageFormat": "declarative_model", "dialect": "postgres"}),
		})})
	handler, err := index.Resolve("store_publish",
		map[string]any{"package": "pkg", "packageFormat": "declarative_model", "dialect": "postgres"}, allow())
	if err != nil {
		t.Fatal(err)
	}
	if handler.HandlerID != "specific" {
		t.Fatalf("expected most specific handler, got %s", handler)
	}
}

func TestResolveSpecificityTieFailsClosed(t *testing.T) {
	index := mustIndex(t, []engineclient.EnabledPack{enabledPack("ext.a.pack", 1,
		[]engineclient.HandlerDecl{
			handlerDecl("left", "store_publish", map[string]string{"packageFormat": "declarative_model"}),
			handlerDecl("right", "store_publish", map[string]string{"dialect": "postgres"}),
		})})
	_, err := index.Resolve("store_publish",
		map[string]any{"package": "pkg", "packageFormat": "declarative_model", "dialect": "postgres"}, allow())
	if err == nil || !strings.Contains(err.Error(), "specificity tie") {
		t.Fatalf("expected specificity tie error, got %v", err)
	}
	if !strings.Contains(err.Error(), "ext.a.pack@1#left") || !strings.Contains(err.Error(), "ext.a.pack@1#right") {
		t.Fatalf("tie error must list candidates: %v", err)
	}
}

func TestResolveHostOverride(t *testing.T) {
	index := mustIndex(t, []engineclient.EnabledPack{
		enabledPack("ext.a.pack", 1, []engineclient.HandlerDecl{handlerDecl("publish-a", "store_publish", nil)}),
		enabledPack("ext.b.pack", 2, []engineclient.HandlerDecl{handlerDecl("publish-b", "store_publish", nil)}),
	})
	handler, err := index.Resolve("store_publish", map[string]any{"package": "pkg", "packageFormat": "declarative_model"},
		withOverride("store_publish", "ext.b.pack@2", allow()))
	if err != nil {
		t.Fatal(err)
	}
	if handler.String() != "ext.b.pack@2#publish-b" {
		t.Fatalf("override selected %s", handler)
	}

	_, err = index.Resolve("store_publish", map[string]any{"package": "pkg", "packageFormat": "declarative_model"},
		withOverride("store_publish", "ext.c.pack@1", allow()))
	if err == nil || !strings.Contains(err.Error(), "does not provide a matching handler") {
		t.Fatalf("expected override miss to fail closed, got %v", err)
	}

	_, err = index.Resolve("store_publish", map[string]any{"package": "pkg", "packageFormat": "declarative_model"},
		withOverride("store_publish", "ext.b.pack", allow()))
	if err == nil || !strings.Contains(err.Error(), "ext.<pack>@<rev>") {
		t.Fatalf("expected invalid override format error, got %v", err)
	}
}

func TestResolveIneligibleCapability(t *testing.T) {
	index := mustIndex(t, []engineclient.EnabledPack{enabledPack("ext.a.pack", 1,
		[]engineclient.HandlerDecl{
			handlerDecl("publish", "store_publish", map[string]string{"packageFormat": "declarative_model"}, "store_exec", "resolve_secret"),
		})})
	_, err := index.Resolve("store_publish", map[string]any{"package": "pkg", "packageFormat": "declarative_model"},
		allow(packmanifest.CapResolveSecret))
	if err == nil {
		t.Fatal("expected missing capability to fail closed")
	}
	for _, want := range []string{`op "store_publish"`, "ext.a.pack@1#publish", `capability "store_exec"`, "not granted"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q must contain %q", err, want)
		}
	}
}

func TestResolveAmbiguousIneligibleStillFailsClosed(t *testing.T) {
	index := mustIndex(t, []engineclient.EnabledPack{
		enabledPack("ext.a.pack", 1, []engineclient.HandlerDecl{handlerDecl("publish-a", "store_publish", nil, "store_exec")}),
		enabledPack("ext.b.pack", 1, []engineclient.HandlerDecl{handlerDecl("publish-b", "store_publish", nil)}),
	})
	_, err := index.Resolve("store_publish", map[string]any{"package": "pkg", "packageFormat": "declarative_model"}, allow())
	if err == nil || !strings.Contains(err.Error(), "ambiguous handler") {
		t.Fatalf("ambiguity must fail closed even when one candidate is ineligible, got %v", err)
	}
}

type perPackChecker struct {
	grantChecker
	packs map[string]map[packmanifest.Capability]bool
}

func (p perPackChecker) GrantsForPack(packID string, capability packmanifest.Capability) bool {
	return p.packs[packID][capability]
}

func TestResolvePerPackGrants(t *testing.T) {
	index := mustIndex(t, []engineclient.EnabledPack{
		enabledPack("ext.a.pack", 1, []engineclient.HandlerDecl{handlerDecl("notify-a", "ext.a.pack:notify", nil, "net_http")}, opDecl("ext.a.pack:notify", "net_http")),
		enabledPack("ext.b.pack", 1, []engineclient.HandlerDecl{handlerDecl("notify-b", "ext.b.pack:notify", nil, "net_http")}, opDecl("ext.b.pack:notify", "net_http")),
	})
	// The host grants net_http to pack A only; pack B's extension op must fail
	// closed even though the host-wide grant exists.
	checker := perPackChecker{
		grantChecker: allow(packmanifest.CapNetHTTP),
		packs: map[string]map[packmanifest.Capability]bool{
			"ext.a.pack": {packmanifest.CapNetHTTP: true},
		},
	}
	if _, err := index.Resolve("ext.b.pack:notify", nil, checker); err == nil ||
		!strings.Contains(err.Error(), `not granted to pack "ext.b.pack"`) {
		t.Fatalf("expected per-pack denial for pack B, got %v", err)
	}
	if _, err := index.Resolve("ext.a.pack:notify", nil, checker); err != nil {
		t.Fatalf("pack A should be eligible: %v", err)
	}
}

func TestResolveExtensionOpStrictPack(t *testing.T) {
	index := mustIndex(t, []engineclient.EnabledPack{enabledPack("ext.a.pack", 4,
		[]engineclient.HandlerDecl{handlerDecl("lint", "ext.a.pack:lint", nil, "fs_read")},
		opDecl("ext.a.pack:lint", "fs_read"))})

	handler, err := index.Resolve("ext.a.pack:lint", map[string]any{}, allow(packmanifest.CapFSRead))
	if err != nil {
		t.Fatal(err)
	}
	if handler.String() != "ext.a.pack@4#lint" {
		t.Fatalf("unexpected handler: %s", handler)
	}

	_, err = index.Resolve("ext.other.pack:lint", map[string]any{}, allow(packmanifest.CapFSRead))
	if err == nil || !strings.Contains(err.Error(), `pack "ext.other.pack" not enabled`) {
		t.Fatalf("expected pack-not-enabled error, got %v", err)
	}

	_, err = index.Resolve("ext.a.pack:missing", map[string]any{}, allow(packmanifest.CapFSRead))
	if err == nil || !strings.Contains(err.Error(), "not declared by pack ext.a.pack@4") {
		t.Fatalf("expected not-declared error, got %v", err)
	}

	_, err = index.Resolve("ext.a.pack", map[string]any{}, allow())
	if err == nil || !strings.Contains(err.Error(), "must be ext.<pack>:<opId>") {
		t.Fatalf("expected malformed ext op error, got %v", err)
	}
}

func TestResolveExtensionOpNoHandlerAndAmbiguous(t *testing.T) {
	declaredOnly := mustIndex(t, []engineclient.EnabledPack{enabledPack("ext.a.pack", 1, nil, opDecl("ext.a.pack:lint"))})
	_, err := declaredOnly.Resolve("ext.a.pack:lint", map[string]any{}, allow())
	if err == nil || !strings.Contains(err.Error(), "no handler registered by pack ext.a.pack@1") {
		t.Fatalf("expected no-handler error, got %v", err)
	}

	ambiguous := mustIndex(t, []engineclient.EnabledPack{enabledPack("ext.a.pack", 1,
		[]engineclient.HandlerDecl{
			handlerDecl("lint-a", "ext.a.pack:lint", nil),
			handlerDecl("lint-b", "ext.a.pack:lint", nil),
		},
		opDecl("ext.a.pack:lint"))})
	_, err = ambiguous.Resolve("ext.a.pack:lint", map[string]any{}, allow())
	if err == nil || !strings.Contains(err.Error(), "ambiguous handler") {
		t.Fatalf("expected ambiguous ext handler error, got %v", err)
	}
}

func TestResolveRejectsNonHandlerBackedOps(t *testing.T) {
	index := mustIndex(t, nil)
	_, err := index.Resolve("log", map[string]any{}, allow())
	if err == nil || !strings.Contains(err.Error(), "native core op cannot be bound") {
		t.Fatalf("expected native op rejection, got %v", err)
	}
	_, err = index.Resolve("no_such_op", map[string]any{}, allow())
	if err == nil || !strings.Contains(err.Error(), "not a known core op") {
		t.Fatalf("expected unknown op rejection, got %v", err)
	}
}

// TestResolveEnforcesRequiredParams covers the hardening gate that closes the
// design §3 gap: required core params are validated before handler resolution,
// so a pack can never bind an op that lacks its mandatory inputs.
func TestResolveEnforcesRequiredParams(t *testing.T) {
	index := mustIndex(t, []engineclient.EnabledPack{enabledPack("ext.a.pack", 1,
		[]engineclient.HandlerDecl{
			handlerDecl("exec", "store_exec", nil),
			handlerDecl("publish", "store_publish", nil),
			handlerDecl("sync", "sync_tree", nil),
			handlerDecl("infra", "infra_apply", nil),
			handlerDecl("image", "image_apply", nil),
		})})

	cases := []struct {
		name   string
		op     string
		params map[string]any
		want   []string
	}{
		{
			name: "store_exec missing profile", op: "store_exec",
			params: map[string]any{"statements": []any{}},
			want:   []string{`op "store_exec"`, `missing required param "profile"`},
		},
		{
			name: "store_exec missing both", op: "store_exec",
			params: map[string]any{},
			want:   []string{`missing required params "profile", "statements"`},
		},
		{
			name: "store_publish missing package", op: "store_publish",
			params: map[string]any{"packageFormat": "declarative_model"},
			want:   []string{`op "store_publish"`, `missing required param "package"`},
		},
		{
			name: "sync_tree missing to", op: "sync_tree",
			params: map[string]any{"from": "app/"},
			want:   []string{`op "sync_tree"`, `missing required param "to"`},
		},
		{
			name: "infra_apply missing package", op: "infra_apply",
			params: map[string]any{},
			want:   []string{`op "infra_apply"`, `missing required param "package"`},
		},
		{
			name: "image_apply missing target", op: "image_apply",
			params: map[string]any{"image": "golden"},
			want:   []string{`op "image_apply"`, `missing required param "target"`},
		},
		{
			name: "nil value counts as missing", op: "store_publish",
			params: map[string]any{"package": nil, "packageFormat": "declarative_model"},
			want:   []string{`missing required param "package"`},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := index.Resolve(tc.op, tc.params, allow())
			if err == nil {
				t.Fatal("expected missing-param failure")
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("error %q must contain %q", err, want)
				}
			}
		})
	}

	// Every required param present binds normally.
	handler, err := index.Resolve("store_publish",
		map[string]any{"package": "pkg", "packageFormat": "declarative_model"}, allow())
	if err != nil {
		t.Fatalf("complete params must bind: %v", err)
	}
	if handler.HandlerID != "publish" {
		t.Fatalf("unexpected handler: %s", handler)
	}

	// Extension ops carry no core required params and still resolve.
	extIndex := mustIndex(t, []engineclient.EnabledPack{enabledPack("ext.a.pack", 1,
		[]engineclient.HandlerDecl{handlerDecl("lint", "ext.a.pack:lint", nil)},
		opDecl("ext.a.pack:lint"))})
	if _, err := extIndex.Resolve("ext.a.pack:lint", map[string]any{}, allow()); err != nil {
		t.Fatalf("extension op must not require core params: %v", err)
	}
}

func TestEnabledPackProvidesJSONContract(t *testing.T) {
	const raw = `{
		"id": "ext.acme.dbmodel",
		"rev": 3,
		"contentHash": "abc123",
		"provides": {
			"handlers": [
				{"id": "store-publish-declarative-model", "op": "store_publish",
				 "match": {"packageFormat": "declarative_model"},
				 "capabilities": ["store_exec", "resolve_secret"]}
			],
			"ops": [{"id": "ext.acme.dbmodel:lint_model", "capabilities": ["fs_read"]}],
			"executors": [{"id": "ext.acme.dbmodel:engine", "capabilities": ["store_exec"]}]
		}
	}`
	var pack engineclient.EnabledPack
	if err := json.Unmarshal([]byte(raw), &pack); err != nil {
		t.Fatal(err)
	}
	if pack.Provides == nil || len(pack.Provides.Handlers) != 1 || len(pack.Provides.Ops) != 1 || len(pack.Provides.Executors) != 1 {
		t.Fatalf("provides JSON contract decode: %+v", pack)
	}
	if pack.Provides.Handlers[0].Match["packageFormat"] != "declarative_model" {
		t.Fatalf("handler match decode: %+v", pack.Provides.Handlers[0])
	}
	index := mustIndex(t, []engineclient.EnabledPack{pack})
	handler, err := index.Resolve("store_publish", map[string]any{"package": "pkg", "packageFormat": "declarative_model"},
		allow(packmanifest.CapStoreExec, packmanifest.CapResolveSecret))
	if err != nil {
		t.Fatal(err)
	}
	if handler.String() != "ext.acme.dbmodel@3#store-publish-declarative-model" {
		t.Fatalf("unexpected handler: %s", handler)
	}
}

func TestBuildIndexFromProvides(t *testing.T) {
	index := mustIndex(t, []engineclient.EnabledPack{enabledPack("ext.a.pack", 7,
		[]engineclient.HandlerDecl{handlerDecl("publish", "store_publish", nil)},
		opDecl("ext.a.pack:lint"))})
	handler, err := index.Resolve("store_publish", map[string]any{"package": "pkg", "packageFormat": "declarative_model"}, allow())
	if err != nil {
		t.Fatal(err)
	}
	if handler.PackRev != 7 {
		t.Fatalf("index lost the pinned rev: %+v", handler)
	}
}

func TestBuildIndexFallbackInspectsBundle(t *testing.T) {
	bundle, hash := handlerBundle(t, "")
	loader := newTestLoader(t, "ext.demo.pack", 1, hash, bundle, "archive")
	index, err := packruntime.BuildIndex(context.Background(), []engineclient.EnabledPack{{
		ID: "ext.demo.pack", Rev: 1, ContentHash: hash,
	}}, loader)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := index.Resolve("store_publish", map[string]any{"package": "pkg", "packageFormat": "declarative_model"},
		allow(packmanifest.CapStoreExec))
	if err != nil {
		t.Fatal(err)
	}
	if handler.HandlerID != "store-publish" || handler.PackHash != hash {
		t.Fatalf("unexpected handler: %+v", handler)
	}
}

func TestBuildIndexLegacyPackInert(t *testing.T) {
	legacy := []byte(`{"format":"manifest","statements":[{"op":"log"}]}`)
	hash := hashHex(legacy)
	loader := newTestLoader(t, "ext.legacy.pack", 1, hash, legacy, "manifest")
	index, err := packruntime.BuildIndex(context.Background(), []engineclient.EnabledPack{{
		ID: "ext.legacy.pack", Rev: 1, ContentHash: hash,
	}}, loader)
	if err != nil {
		t.Fatal(err)
	}
	_, err = index.Resolve("ext.legacy.pack:lint", map[string]any{}, allow())
	if err == nil || !strings.Contains(err.Error(), "not declared by pack ext.legacy.pack@1") {
		t.Fatalf("legacy pack must provide no handlers, got %v", err)
	}
}

func TestBuildIndexRejectsUnknownCapability(t *testing.T) {
	_, err := packruntime.BuildIndex(context.Background(), []engineclient.EnabledPack{
		enabledPack("ext.a.pack", 1, []engineclient.HandlerDecl{handlerDecl("h", "store_publish", nil, "teleport")}),
	}, nil)
	if err == nil || !strings.Contains(err.Error(), `unknown capability "teleport"`) {
		t.Fatalf("expected unknown capability rejection, got %v", err)
	}
}

func TestBuildIndexRejectsDuplicatePack(t *testing.T) {
	pack := enabledPack("ext.a.pack", 1, nil)
	_, err := packruntime.BuildIndex(context.Background(), []engineclient.EnabledPack{pack, pack}, nil)
	if err == nil || !strings.Contains(err.Error(), "listed more than once") {
		t.Fatalf("expected duplicate pack rejection, got %v", err)
	}
}
