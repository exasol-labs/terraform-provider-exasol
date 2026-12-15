package resources

import (
	"context"
	"reflect"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
)

type mapPrivate map[string][]byte

func (m mapPrivate) GetKey(_ context.Context, key string) ([]byte, diag.Diagnostics) {
	return m[key], nil
}

func (m mapPrivate) SetKey(_ context.Context, key string, value []byte) diag.Diagnostics {
	if len(value) == 0 {
		delete(m, key)
	} else {
		m[key] = value
	}
	return nil
}

func TestAllPrivilegesRecord(t *testing.T) {
	ctx := context.Background()
	p := mapPrivate{}
	if _, known := knownAllPrivileges(ctx, p); known {
		t.Fatal("empty private state: want no record")
	}
	rows := []string{"ALTER", "SELECT", "USAGE"}
	if d := storeAllPrivileges(ctx, p, rows); d.HasError() {
		t.Fatal(d)
	}
	got, known := knownAllPrivileges(ctx, p)
	if !known || !reflect.DeepEqual(got, rows) {
		t.Fatalf("got %v %v, want %v", got, known, rows)
	}
	if d := storeAllPrivileges(ctx, p, nil); d.HasError() {
		t.Fatal(d)
	}
	if _, known := knownAllPrivileges(ctx, p); known {
		t.Fatal("record not removed")
	}
	if _, known := knownAllPrivileges(ctx, nil); known {
		t.Fatal("nil private state: want no record")
	}
}

func TestContainsAll(t *testing.T) {
	for _, tc := range []struct {
		have, want []string
		ok         bool
	}{
		{[]string{"ALTER", "SELECT"}, []string{"SELECT"}, true},
		{[]string{"ALTER", "SELECT"}, []string{"ALTER", "SELECT"}, true},
		{[]string{"ALTER"}, []string{"ALTER", "SELECT"}, false},
		{nil, nil, true},
	} {
		if got := containsAll(tc.have, tc.want); got != tc.ok {
			t.Errorf("containsAll(%v, %v) = %v, want %v", tc.have, tc.want, got, tc.ok)
		}
	}
}
