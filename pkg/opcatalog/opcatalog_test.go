package opcatalog

import (
	"reflect"
	"testing"
)

func TestLookupCoreOps(t *testing.T) {
	want := map[string]struct {
		class    Class
		required []string
		selector []string
	}{
		"verify_digest":   {ClassNative, nil, nil},
		"log":             {ClassNative, nil, nil},
		"arm_reboot":      {ClassNative, nil, nil},
		"extract_archive": {ClassNative, []string{"from", "to"}, nil},
		"patch_doc":       {ClassNative, []string{"path"}, nil},
		"service_stop":    {ClassNative, []string{"name"}, nil},
		"service_start":   {ClassNative, []string{"name"}, nil},
		"service_recycle": {ClassNative, []string{"name"}, nil},
		"emit_evidence":   {ClassNative, nil, nil},
		"invoke_tool":     {ClassNative, []string{"tool"}, nil},
		"store_exec":      {ClassHandlerBacked, []string{"profile", "statements"}, []string{"dialect"}},
		"store_publish":   {ClassHandlerBacked, []string{"package", "packageFormat"}, []string{"packageFormat"}},
		"sync_tree":       {ClassHandlerBacked, []string{"from", "to"}, nil},
		"infra_apply":     {ClassHandlerBacked, []string{"package"}, []string{"format"}},
		"image_apply":     {ClassHandlerBacked, []string{"image", "target"}, []string{"targetKind"}},
	}
	for id, expected := range want {
		op, ok := Lookup(id)
		if !ok {
			t.Fatalf("Lookup(%q) = false, want true", id)
		}
		if op.ID != id {
			t.Errorf("Lookup(%q).ID = %q", id, op.ID)
		}
		if op.Class != expected.class {
			t.Errorf("Lookup(%q).Class = %q, want %q", id, op.Class, expected.class)
		}
		if !reflect.DeepEqual(op.RequiredParams, expected.required) {
			t.Errorf("Lookup(%q).RequiredParams = %v, want %v", id, op.RequiredParams, expected.required)
		}
		if !reflect.DeepEqual(op.SelectorKeys, expected.selector) {
			t.Errorf("Lookup(%q).SelectorKeys = %v, want %v", id, op.SelectorKeys, expected.selector)
		}
		if op.Description == "" {
			t.Errorf("Lookup(%q).Description is empty", id)
		}
	}
	if got := len(CoreOps()); got != len(want) {
		t.Errorf("CoreOps() length = %d, want %d", got, len(want))
	}
}

func TestLookupUnknown(t *testing.T) {
	for _, id := range []string{"", "ext.acme.dbmodel:lint", "not_an_op"} {
		if _, ok := Lookup(id); ok {
			t.Errorf("Lookup(%q) = true, want false", id)
		}
	}
}

func TestCoreOpsReturnsCopy(t *testing.T) {
	first := CoreOps()
	first[0].ID = "mutated"
	first[0].RequiredParams = append(first[0].RequiredParams, "mutated")
	second := CoreOps()
	if second[0].ID == "mutated" {
		t.Fatal("CoreOps returned shared slice storage")
	}
	if len(second[0].RequiredParams) != 0 {
		t.Fatal("CoreOps returned shared params storage")
	}
}

func TestIsKnownCapability(t *testing.T) {
	for _, name := range []string{
		"fs_read", "fs_write_scoped", "tool_run", "resolve_secret",
		"emit_evidence", "store_exec", "net_http", "net_tcp",
	} {
		if !IsKnownCapability(name) {
			t.Errorf("IsKnownCapability(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"", "fs_read_all", "net_udp", "bundle_read"} {
		if IsKnownCapability(name) {
			t.Errorf("IsKnownCapability(%q) = true, want false", name)
		}
	}
}
