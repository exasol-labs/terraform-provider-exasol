package resources

import (
	"context"
	"database/sql"
	"reflect"
	"testing"

	_ "github.com/exasol/exasol-driver-go"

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

// A failed read after GRANT ALL must not fail the apply (that would taint a
// working grant): it is a warning, and the stale record is removed so the next
// refresh records the rows that exist then.
func TestRecordAllPrivilegesReadFailure(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("exasol", "exa:localhost:1;user=x;password=x")
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close() // every query now fails
	p := mapPrivate{}
	_ = storeAllPrivileges(ctx, p, []string{"SELECT"})
	d := recordAllPrivileges(ctx, db, p, "R", "SCHEMA", "S", []string{"ALL"})
	if d.HasError() || d.WarningsCount() != 1 {
		t.Fatalf("want one warning and no error, got %v", d)
	}
	if _, known := knownAllPrivileges(ctx, p); known {
		t.Fatal("stale record kept after a failed read")
	}
	if d := recordAllPrivileges(ctx, db, p, "R", "SCHEMA", "S", []string{"SELECT"}); d.HasError() {
		t.Fatalf("without ALL no read is needed, got %v", d)
	}
}

func TestWithRecordedAll(t *testing.T) {
	ctx := context.Background()
	p := mapPrivate{}
	if got := withRecordedAll(ctx, p, []string{"SELECT"}); !reflect.DeepEqual(got, []string{"SELECT"}) {
		t.Fatalf("no record: got %v", got)
	}
	_ = storeAllPrivileges(ctx, p, []string{"INSERT", "SELECT"})
	if got := withRecordedAll(ctx, p, []string{"SELECT"}); !reflect.DeepEqual(got, []string{"ALL", "SELECT"}) {
		t.Fatalf("record, no ALL: got %v", got)
	}
	if got := withRecordedAll(ctx, p, []string{"all"}); !reflect.DeepEqual(got, []string{"all"}) {
		t.Fatalf("record, ALL listed: got %v", got)
	}
}
