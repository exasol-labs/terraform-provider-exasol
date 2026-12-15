package resources

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"terraform-provider-exasol/internal/exasolclient"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"
)

var _ resource.Resource = &ObjectPrivilegeResource{}
var _ resource.ResourceWithImportState = &ObjectPrivilegeResource{}

// ObjectPrivilegeResource manages Exasol object privileges.
// Object privileges are granted on schemas, tables, views, scripts, etc.
type ObjectPrivilegeResource struct {
	db      *sql.DB
	reads   *exasolclient.ReadCache
	renames *exasolclient.RenameLog
}

func NewObjectPrivilegeResource() resource.Resource {
	return &ObjectPrivilegeResource{}
}

func (r *ObjectPrivilegeResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_object_privilege"
}

func (r *ObjectPrivilegeResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Grants object-level privileges to users or roles. " +
			"Object privileges include SELECT, INSERT, UPDATE, DELETE on tables; " +
			"USAGE, CREATE TABLE on schemas; etc. " +
			"You can specify a single privilege or a list of privileges. " +
			"Use 'ALL' to grant all applicable privileges for the object type. " +
			"Exasol stores ALL as one privilege row per privilege, and which rows it creates depends on the " +
			"object type, the grantee (REFERENCES is granted to users, never to roles) and the Exasol version. " +
			"The provider records the rows Exasol created for ALL and reports drift when any of them is revoked " +
			"outside Terraform; apply then grants ALL again. For grants created before provider 0.3.4, or imported, " +
			"the rows that exist at the first refresh are recorded.",
		Attributes: map[string]schema.Attribute{
			"grantee": schema.StringAttribute{
				Required:    true,
				Description: "User or role name receiving the privilege.",
			},
			"privileges": schema.ListAttribute{
				ElementType: types.StringType,
				Required:    true,
				Description: "List of privilege names: SELECT, INSERT, UPDATE, DELETE, USAGE, CREATE TABLE, ALTER, DROP, or ALL. Can be a single privilege or multiple.",
			},
			"object_type": schema.StringAttribute{
				Required:    true,
				Description: "Object type: SCHEMA, TABLE, VIEW, SCRIPT, FUNCTION, etc.",
			},
			"object_name": schema.StringAttribute{
				Required:    true,
				Description: "Qualified object name (e.g., 'MYSCHEMA' for schema, 'MYSCHEMA.MYTABLE' for table).",
			},
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Terraform ID in format: GRANTEE|PRIVILEGES|OBJECT_TYPE|OBJECT_NAME",
			},
		},
	}
}

func (r *ObjectPrivilegeResource) Configure(_ context.Context, req resource.ConfigureRequest, _ *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	if c, ok := req.ProviderData.(*exasolclient.Client); ok {
		r.db = c.DB
		r.reads = c.Reads
		r.renames = c.Renames
	}
}

type objectPrivilegeModel struct {
	ID         types.String `tfsdk:"id"`
	Grantee    types.String `tfsdk:"grantee"`
	Privileges types.List   `tfsdk:"privileges"`
	ObjectType types.String `tfsdk:"object_type"`
	ObjectName types.String `tfsdk:"object_name"`
}

func (r *ObjectPrivilegeResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan objectPrivilegeModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	defer lockGrantees(plan.Grantee.ValueString())()
	if r.db == nil {
		resp.Diagnostics.AddError("Database not configured", "Provider did not supply a database connection.")
		return
	}

	grantee := strings.ToUpper(plan.Grantee.ValueString())
	objectType := strings.ToUpper(plan.ObjectType.ValueString())
	objectName := qualify(plan.ObjectName.ValueString())

	// Validate identifiers
	if !isValidIdentifier(grantee) {
		resp.Diagnostics.AddError("Invalid grantee", "Grantee name contains invalid characters")
		return
	}

	// Extract privileges from list
	var privileges []string
	resp.Diagnostics.Append(plan.Privileges.ElementsAs(ctx, &privileges, false)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Grant each privilege
	for _, privilege := range privileges {
		priv := strings.ToUpper(privilege)
		stmt := fmt.Sprintf(`GRANT %s ON %s %s TO "%s"`, priv, objectType, objectName, grantee)
		tflog.Info(ctx, "Granting object privilege", map[string]any{"sql": stmt})
		if _, err := execWrite(ctx, r.db, r.reads, stmt); err != nil {
			resp.Diagnostics.AddError(fmt.Sprintf("GRANT %s failed", priv), err.Error())
			return
		}
	}

	plan.ID = types.StringValue(objectPrivilegeID(plan))
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	target := unquotedName(plan.ObjectName.ValueString())
	resp.Diagnostics.Append(storeObjectTarget(ctx, resp.Private, target)...)
	resp.Diagnostics.Append(recordAllPrivileges(ctx, r.db, resp.Private, grantee, objectType, target, privileges)...)
}

func (r *ObjectPrivilegeResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.db == nil {
		resp.Diagnostics.AddError("Database not configured", "Provider did not supply a database connection.")
		return
	}

	var state objectPrivilegeModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	grantee := strings.ToUpper(state.Grantee.ValueString())
	objectType := strings.ToUpper(state.ObjectType.ValueString())
	objectName, known := knownObjectTarget(ctx, req.Private)
	if !known {
		var err error
		objectName, _, err = objectTarget(ctx, r.db, state.ObjectName.ValueString())
		if err != nil {
			resp.Diagnostics.AddError("Check object failed", err.Error())
			return
		}
	}

	// Extract privileges from list
	var privileges []string
	resp.Diagnostics.Append(state.Privileges.ElementsAs(ctx, &privileges, false)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Check if privileges exist
	var foundPrivileges []string
	seen := make(map[string]bool)
	found := func(priv string) {
		if !seen[priv] {
			seen[priv] = true
			foundPrivileges = append(foundPrivileges, priv)
		}
	}
	for _, privilege := range privileges {
		priv := strings.ToUpper(privilege)
		if priv == "ALL" {
			// Exasol stores ALL as one row per privilege. ALL is held while
			// every row recorded after GRANT ALL still exists. Otherwise state
			// gets the rows that are left, so the plan shows the drift and
			// apply grants ALL again.
			rows, err := cachedObjectPrivilegeRows(ctx, r.db, r.reads, grantee, objectType, objectName)
			if err != nil {
				resp.Diagnostics.AddError("Read object privilege failed", err.Error())
				return
			}
			recorded, known := knownAllPrivileges(ctx, req.Private)
			if !known && len(rows) > 0 {
				// State from before the rows were recorded, or an import: the
				// rows that exist now become the reference.
				recorded = rows
				resp.Diagnostics.Append(storeAllPrivileges(ctx, resp.Private, rows)...)
			}
			if len(rows) > 0 && containsAll(rows, recorded) {
				found("ALL")
				continue
			}
			tflog.Info(ctx, "ALL privilege incomplete, rows were revoked outside Terraform", map[string]any{
				"grantee": grantee, "object": objectName, "recorded": recorded, "present": rows,
			})
			for _, row := range rows {
				found(row)
			}
			continue
		}
		exists, err := cachedObjectPrivilegeExists(ctx, r.db, r.reads, grantee, priv, objectType, objectName)
		if err != nil {
			resp.Diagnostics.AddError("Read object privilege failed", err.Error())
			return
		}
		if exists {
			found(priv)
		}
	}

	// If no privileges found, remove resource
	if len(foundPrivileges) == 0 {
		resp.State.RemoveResource(ctx)
		return
	}

	// Update state with found privileges (in case some were revoked outside Terraform)
	privList, diags := types.ListValueFrom(ctx, types.StringType, foundPrivileges)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	state.Privileges = privList
	state.ID = types.StringValue(objectPrivilegeID(state))
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(storeObjectTarget(ctx, resp.Private, objectName)...)
}

func (r *ObjectPrivilegeResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	// Update may REVOKE; serialize it with Delete to avoid transaction
	// collisions (40001), see delete_mutex.go.
	lockDelete()
	defer unlockDelete()

	var plan, state objectPrivilegeModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	defer lockGranteesAndRenames(r.renames, plan.Grantee.ValueString(), state.Grantee.ValueString())()
	if r.db == nil {
		resp.Diagnostics.AddError("Database not configured", "Provider did not supply a database connection.")
		return
	}

	// Extract old and new privileges
	var oldPrivileges, newPrivileges []string
	resp.Diagnostics.Append(state.Privileges.ElementsAs(ctx, &oldPrivileges, false)...)
	resp.Diagnostics.Append(plan.Privileges.ElementsAs(ctx, &newPrivileges, false)...)
	if resp.Diagnostics.HasError() {
		return
	}

	oldGrantee := strings.ToUpper(state.Grantee.ValueString())
	newGrantee := strings.ToUpper(plan.Grantee.ValueString())
	oldObjectType := strings.ToUpper(state.ObjectType.ValueString())
	newObjectType := strings.ToUpper(plan.ObjectType.ValueString())
	// The old target is the known one from private state (see Read).
	oldTarget, known := knownObjectTarget(ctx, req.Private)
	if !known {
		var err error
		oldTarget, _, err = objectTarget(ctx, r.db, state.ObjectName.ValueString())
		if err != nil {
			resp.Diagnostics.AddError("Check object failed", err.Error())
			return
		}
	}
	// The new target stays the known one while object_name keeps its
	// spelling: a case twin that appears later (e.g. "s" next to the "S" an
	// imported spelling resolved to) must not take the grant over. A changed
	// spelling is resolved like an unknown target, so GRANT below goes where
	// the lookups go.
	//
	// With an unchanged spelling, if the known target's schema was renamed in
	// this run, the configured spelling now names whatever object holds it
	// exactly: the renamed object itself ("S" renamed to "s" for an imported
	// spelling "s"), or another object that took over the name (a swap). If no
	// object holds it, the known target stays and the existence check below
	// fails before anything is revoked.
	newTarget := oldTarget
	if state.ObjectName.ValueString() == plan.ObjectName.ValueString() {
		schema, _, _ := strings.Cut(oldTarget, ".")
		if _, renamed := r.renames.Lookup(exasolclient.RenameSchema, schema); renamed {
			spelling := unquotedName(plan.ObjectName.ValueString())
			found, err := objectExists(ctx, r.db, spelling)
			if err != nil {
				resp.Diagnostics.AddError("Check object failed", err.Error())
				return
			}
			if found {
				newTarget = spelling
			}
		}
	} else {
		var err error
		newTarget, _, err = objectTarget(ctx, r.db, plan.ObjectName.ValueString())
		if err != nil {
			resp.Diagnostics.AddError("Check object failed", err.Error())
			return
		}
	}
	newObjectName := qualify(newTarget)

	// If grantee, object type, or target object changed, revoke all old and
	// grant all new. A grantee or schema renamed away in this run counts as
	// changed even if the configured name is the same.
	if oldGrantee != newGrantee || oldObjectType != newObjectType || oldTarget != newTarget ||
		renamedAway(r.renames, exasolclient.RenamePrincipal, oldGrantee, newGrantee) ||
		objectRenamedAway(r.renames, oldTarget, newTarget) {
		if !requireExists(ctx, r.db, resp.Diagnostics.AddError, "Grantee", newGrantee, principalExists) ||
			!requireExists(ctx, r.db, resp.Diagnostics.AddError, newObjectType, newTarget, objectExists) {
			return
		}
		// Find where the previous privileges live now: Exasol moves them to
		// the new name when the grantee or schema is renamed. Revoke every
		// previous privilege there that this resource does not keep. A dropped
		// grantee or object took its privileges with it. Lookup and REVOKE use
		// the same target name (see objectTarget), so the REVOKE always hits the
		// object the lookup found.
		newLookupName := newTarget
		curGrantee, granteeGone, err := resolveEndpoint(ctx, r.db, r.renames, exasolclient.RenamePrincipal, oldGrantee, newGrantee, principalExists)
		if err != nil {
			resp.Diagnostics.AddError("Check grantee failed", err.Error())
			return
		}
		curObject, objectGone, err := resolveKnownObject(ctx, r.db, r.renames, oldTarget)
		if err != nil {
			resp.Diagnostics.AddError("Check object failed", err.Error())
			return
		}
		if !granteeGone && !objectGone {
			sameLocation := curGrantee == newGrantee && oldObjectType == newObjectType &&
				curObject == newLookupName
			keep := make(map[string]bool)
			if sameLocation {
				for _, p := range newPrivileges {
					keep[strings.ToUpper(p)] = true
				}
			}
			// ALL covers every object privilege: nothing to revoke where it stays.
			keepAll := sameLocation && keep["ALL"]
			for _, privilege := range oldPrivileges {
				priv := strings.ToUpper(privilege)
				if keep[priv] || keepAll {
					continue
				}
				exists, err := checkObjectPrivilegeExists(ctx, r.db, curGrantee, priv, oldObjectType, curObject)
				if err != nil {
					resp.Diagnostics.AddError("Check object privilege failed", err.Error())
					return
				}
				if !exists {
					continue
				}
				revokeStmt := fmt.Sprintf(`REVOKE %s ON %s %s FROM "%s"`, priv, oldObjectType, qualify(curObject), curGrantee)
				tflog.Info(ctx, "Revoking old object privilege", map[string]any{"sql": revokeStmt})
				if _, err := execWrite(ctx, r.db, r.reads, revokeStmt); err != nil {
					resp.Diagnostics.AddError(fmt.Sprintf("REVOKE %s failed", priv), err.Error())
					return
				}
			}
		}

		// Grant new privileges. A single privilege moved by a rename is skipped.
		// ALL is always granted: Exasol expands it into one row per privilege,
		// so one existing row does not mean ALL is held, and GRANT ALL is
		// idempotent.
		for _, privilege := range newPrivileges {
			priv := strings.ToUpper(privilege)
			if priv != "ALL" {
				exists, err := checkObjectPrivilegeExists(ctx, r.db, newGrantee, priv, newObjectType, newLookupName)
				if err != nil {
					resp.Diagnostics.AddError("Check object privilege failed", err.Error())
					return
				}
				if exists {
					continue
				}
			}
			grantStmt := fmt.Sprintf(`GRANT %s ON %s %s TO "%s"`, priv, newObjectType, newObjectName, newGrantee)
			tflog.Info(ctx, "Granting new object privilege", map[string]any{"sql": grantStmt})
			if _, err := execWrite(ctx, r.db, r.reads, grantStmt); err != nil {
				resp.Diagnostics.AddError(fmt.Sprintf("GRANT %s failed", priv), err.Error())
				return
			}
		}
	} else {
		// Only privileges changed - calculate diff
		oldPrivSet := make(map[string]bool)
		for _, p := range oldPrivileges {
			oldPrivSet[strings.ToUpper(p)] = true
		}
		newPrivSet := make(map[string]bool)
		for _, p := range newPrivileges {
			newPrivSet[strings.ToUpper(p)] = true
		}

		// Revoke privileges that are no longer in the list. Lookup and REVOKE
		// use the known target, as in the other branches; it equals newTarget
		// here (otherwise the branch above runs).
		// ALL covers every object privilege, so with ALL in the new list
		// nothing is revoked (e.g. the rows left after a partial REVOKE).
		lookupName := oldTarget
		for priv := range oldPrivSet {
			if newPrivSet[priv] || newPrivSet["ALL"] {
				continue
			}
			exists, err := checkObjectPrivilegeExists(ctx, r.db, newGrantee, priv, newObjectType, lookupName)
			if err != nil {
				resp.Diagnostics.AddError("Check object privilege failed", err.Error())
				return
			}
			if !exists {
				continue
			}
			revokeStmt := fmt.Sprintf(`REVOKE %s ON %s %s FROM "%s"`, priv, newObjectType, qualify(lookupName), newGrantee)
			tflog.Info(ctx, "Revoking removed privilege", map[string]any{"sql": revokeStmt})
			if _, err := execWrite(ctx, r.db, r.reads, revokeStmt); err != nil {
				resp.Diagnostics.AddError(fmt.Sprintf("REVOKE %s failed", priv), err.Error())
				return
			}
		}

		// Grant new privileges
		for priv := range newPrivSet {
			if !oldPrivSet[priv] {
				grantStmt := fmt.Sprintf(`GRANT %s ON %s %s TO "%s"`, priv, newObjectType, newObjectName, newGrantee)
				tflog.Info(ctx, "Granting new privilege", map[string]any{"sql": grantStmt})
				if _, err := execWrite(ctx, r.db, r.reads, grantStmt); err != nil {
					resp.Diagnostics.AddError(fmt.Sprintf("GRANT %s failed", priv), err.Error())
					return
				}
			}
		}
	}

	plan.ID = types.StringValue(objectPrivilegeID(plan))
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(storeObjectTarget(ctx, resp.Private, newTarget)...)
	resp.Diagnostics.Append(recordAllPrivileges(ctx, r.db, resp.Private, newGrantee, newObjectType, newTarget, newPrivileges)...)
}

func (r *ObjectPrivilegeResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	// Serialize delete operations to prevent transaction collision errors
	lockDelete()
	defer unlockDelete()

	var state objectPrivilegeModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if r.db == nil {
		resp.Diagnostics.AddError("Database not configured", "Provider did not supply a database connection.")
		return
	}

	grantee := strings.ToUpper(state.Grantee.ValueString())
	objectType := strings.ToUpper(state.ObjectType.ValueString())
	// Lookup and REVOKE use the same target name, see objectTarget. A grantee
	// or schema renamed in this run carries the privileges to its new name.
	if current, ok := r.renames.Lookup(exasolclient.RenamePrincipal, grantee); ok {
		grantee = current
	}
	// Lock the name the grant lives under now, too: a Create on it must wait.
	defer lockGrantees(state.Grantee.ValueString(), grantee)()
	oldTarget, known := knownObjectTarget(ctx, req.Private)
	if !known {
		var err error
		oldTarget, _, err = objectTarget(ctx, r.db, state.ObjectName.ValueString())
		if err != nil {
			resp.Diagnostics.AddError("Check object failed", err.Error())
			return
		}
	}
	lookupName, gone, err := resolveKnownObject(ctx, r.db, r.renames, oldTarget)
	if err != nil {
		resp.Diagnostics.AddError("Check object failed", err.Error())
		return
	}
	if gone {
		// The object was dropped and its privileges with it.
		return
	}
	objectName := qualify(lookupName)

	// Extract privileges from list
	var privileges []string
	resp.Diagnostics.Append(state.Privileges.ElementsAs(ctx, &privileges, false)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Revoke each privilege that still exists; a renamed or dropped grantee
	// leaves nothing to revoke.
	for _, privilege := range privileges {
		priv := strings.ToUpper(privilege)
		exists, err := checkObjectPrivilegeExists(ctx, r.db, grantee, priv, objectType, lookupName)
		if err != nil {
			resp.Diagnostics.AddError("Check object privilege failed", err.Error())
			return
		}
		if !exists {
			continue
		}
		stmt := fmt.Sprintf(`REVOKE %s ON %s %s FROM "%s"`, priv, objectType, objectName, grantee)
		tflog.Info(ctx, "Revoking object privilege", map[string]any{"sql": stmt})
		if _, err := execWrite(ctx, r.db, r.reads, stmt); err != nil {
			resp.Diagnostics.AddError(fmt.Sprintf("REVOKE %s failed", priv), err.Error())
		}
	}
}

func (r *ObjectPrivilegeResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	// ID format: GRANTEE|PRIVILEGES|OBJECT_TYPE|OBJECT_NAME
	// Privileges are comma-separated: GRANTEE|SELECT,INSERT,UPDATE|TABLE|MYSCHEMA.MYTABLE
	parts := strings.Split(req.ID, "|")
	if len(parts) != 4 {
		resp.Diagnostics.AddError("Invalid import ID",
			`Expected format: "GRANTEE|PRIVILEGE1,PRIVILEGE2|OBJECT_TYPE|OBJECT_NAME"`)
		return
	}

	privileges := strings.Split(parts[1], ",")
	var privList []attr.Value
	for _, priv := range privileges {
		privList = append(privList, types.StringValue(strings.TrimSpace(priv)))
	}

	resp.State.SetAttribute(ctx, path.Root("grantee"), parts[0])
	resp.State.SetAttribute(ctx, path.Root("privileges"), types.ListValueMust(types.StringType, privList))
	resp.State.SetAttribute(ctx, path.Root("object_type"), parts[2])
	resp.State.SetAttribute(ctx, path.Root("object_name"), parts[3])
	resp.State.SetAttribute(ctx, path.Root("id"), req.ID)
}

func objectPrivilegeID(m objectPrivilegeModel) string {
	grantee := strings.ToUpper(m.Grantee.ValueString())
	objectType := strings.ToUpper(m.ObjectType.ValueString())
	objectName := strings.ToUpper(m.ObjectName.ValueString())

	// Extract and sort privileges for consistent ID
	var privileges []string
	m.Privileges.ElementsAs(context.Background(), &privileges, false)
	for i, p := range privileges {
		privileges[i] = strings.ToUpper(p)
	}
	sort.Strings(privileges)
	privilegesStr := strings.Join(privileges, ",")

	return fmt.Sprintf("%s|%s|%s|%s", grantee, privilegesStr, objectType, objectName)
}

func checkObjectPrivilegeExists(ctx context.Context, db *sql.DB, grantee, privilege, objectType, objectName string) (bool, error) {
	tflog.Debug(ctx, "Checking object privilege existence", map[string]any{
		"grantee":     grantee,
		"privilege":   privilege,
		"object_type": objectType,
		"object_name": objectName,
	})

	where, args := objectPrivilegeWhere(grantee, objectType, objectName)

	// Special handling for "ALL" privilege
	if privilege == "ALL" {
		// First, try to find "ALL" privilege directly
		var dummy int
		err := db.QueryRowContext(ctx, `SELECT 1 FROM EXA_DBA_OBJ_PRIVS WHERE PRIVILEGE = 'ALL' AND `+where, args...).Scan(&dummy)
		if err == nil {
			tflog.Debug(ctx, "Object privilege 'ALL' found in EXA_DBA_OBJ_PRIVS")
			return true, nil
		}
		if err != sql.ErrNoRows {
			return false, err
		}

		// If "ALL" is not found directly, check if any individual privileges exist
		var count int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM EXA_DBA_OBJ_PRIVS WHERE `+where, args...).Scan(&count); err != nil {
			return false, err
		}
		if count > 0 {
			tflog.Debug(ctx, "Object privileges found (ALL may have been expanded)", map[string]any{"count": count})
			return true, nil
		}
		return false, nil
	}

	// For non-ALL privileges, query directly
	var dummy int
	err := db.QueryRowContext(ctx, `SELECT 1 FROM EXA_DBA_OBJ_PRIVS WHERE PRIVILEGE = ? AND `+where, append([]any{privilege}, args...)...).Scan(&dummy)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// objectPrivilegeWhere selects the EXA_DBA_OBJ_PRIVS rows of one grantee on one
// object. EXA_DBA_OBJ_PRIVS stores SCHEMA.TABLE as OBJECT_SCHEMA + OBJECT_NAME,
// and a schema as OBJECT_NAME with an empty OBJECT_SCHEMA.
func objectPrivilegeWhere(grantee, objectType, objectName string) (string, []any) {
	where := `GRANTEE = ? AND OBJECT_TYPE = ? AND OBJECT_NAME = ?`
	args := []any{grantee, objectType}
	unquoted := strings.ReplaceAll(objectName, `"`, "")
	if schema, name, qualified := strings.Cut(unquoted, "."); qualified {
		where += ` AND OBJECT_SCHEMA = ?`
		args = append(args, name, schema)
	} else {
		args = append(args, unquoted)
	}
	return where, args
}

// objectPrivilegeRows lists the privileges a grantee holds on an object,
// sorted, read directly (not from the read cache).
func objectPrivilegeRows(ctx context.Context, db *sql.DB, grantee, objectType, objectName string) ([]string, error) {
	where, args := objectPrivilegeWhere(grantee, objectType, objectName)
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT PRIVILEGE FROM EXA_DBA_OBJ_PRIVS WHERE `+where+` ORDER BY PRIVILEGE`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var privs []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		privs = append(privs, p)
	}
	return privs, rows.Err()
}

// cachedObjectPrivilegeRows is objectPrivilegeRows on the read cache, for Read.
// It matches OBJECT_SCHEMA only when objectName is qualified.
func cachedObjectPrivilegeRows(ctx context.Context, db *sql.DB, reads *exasolclient.ReadCache, grantee, objectType, objectName string) ([]string, error) {
	unquoted := strings.ReplaceAll(objectName, `"`, "")
	schema, name, qualified := strings.Cut(unquoted, ".")
	if !qualified {
		name = unquoted
	}
	rows, err := reads.Rows(ctx, db,
		`SELECT GRANTEE, OBJECT_TYPE, OBJECT_NAME, OBJECT_SCHEMA, PRIVILEGE FROM EXA_DBA_OBJ_PRIVS`,
		grantee, objectType, name)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	var privs []string
	for _, row := range rows {
		if qualified && (!row[3].Valid || row[3].String != schema) {
			continue
		}
		if !seen[row[4].String] {
			seen[row[4].String] = true
			privs = append(privs, row[4].String)
		}
	}
	sort.Strings(privs)
	return privs, nil
}

// containsAll reports whether have includes every entry of want.
func containsAll(have, want []string) bool {
	set := make(map[string]bool, len(have))
	for _, h := range have {
		set[h] = true
	}
	for _, w := range want {
		if !set[w] {
			return false
		}
	}
	return true
}

// cachedObjectPrivilegeExists is checkObjectPrivilegeExists on the read cache,
// for Read. It matches the same rows: OBJECT_SCHEMA only when objectName is
// qualified, and for ALL any privilege, because Exasol may list ALL expanded.
func cachedObjectPrivilegeExists(ctx context.Context, db *sql.DB, reads *exasolclient.ReadCache, grantee, privilege, objectType, objectName string) (bool, error) {
	privs, err := cachedObjectPrivilegeRows(ctx, db, reads, grantee, objectType, objectName)
	if err != nil {
		return false, err
	}
	if privilege == "ALL" {
		return len(privs) > 0, nil
	}
	return containsAll(privs, []string{privilege}), nil
}

// objectTargetKey stores the exact object a privilege was granted on (SCHEMA or
// SCHEMA.NAME, case as in Exasol, no quotes) in private state. object_name keeps
// the configured spelling, which can differ in case (e.g. after an import).
const objectTargetKey = "object_target"

type privateGetter interface {
	GetKey(ctx context.Context, key string) ([]byte, diag.Diagnostics)
}

type privateSetter interface {
	SetKey(ctx context.Context, key string, value []byte) diag.Diagnostics
}

// knownObjectTarget returns the stored exact target, if any.
func knownObjectTarget(ctx context.Context, p privateGetter) (string, bool) {
	if p == nil {
		return "", false
	}
	raw, diags := p.GetKey(ctx, objectTargetKey)
	if diags.HasError() || len(raw) == 0 {
		return "", false
	}
	var target string
	if err := json.Unmarshal(raw, &target); err != nil || target == "" {
		return "", false
	}
	return target, true
}

func storeObjectTarget(ctx context.Context, p privateSetter, target string) diag.Diagnostics {
	if p == nil {
		return nil
	}
	raw, err := json.Marshal(target)
	if err != nil {
		var diags diag.Diagnostics
		diags.AddError("Store object target failed", err.Error())
		return diags
	}
	return p.SetKey(ctx, objectTargetKey, raw)
}

// unquotedName is the configured object name as qualify() targets it.
func unquotedName(name string) string { return strings.ReplaceAll(name, `"`, "") }

// allPrivilegesKey stores in private state the privilege rows Exasol created
// for GRANT ALL. Exasol does not store ALL: it writes one row per privilege,
// and which rows depends on the object type, on the grantee (REFERENCES goes
// to users, never to roles) and on the Exasol version. Read compares the
// current rows with this list, so a partial REVOKE outside Terraform shows as
// drift without a hard-coded expansion that could go wrong on another version.
const allPrivilegesKey = "all_privileges"

// knownAllPrivileges returns the recorded ALL rows, if any.
func knownAllPrivileges(ctx context.Context, p privateGetter) ([]string, bool) {
	if p == nil {
		return nil, false
	}
	raw, diags := p.GetKey(ctx, allPrivilegesKey)
	if diags.HasError() || len(raw) == 0 {
		return nil, false
	}
	var privs []string
	if err := json.Unmarshal(raw, &privs); err != nil || len(privs) == 0 {
		return nil, false
	}
	return privs, true
}

// storeAllPrivileges records the ALL rows; an empty list removes the record.
func storeAllPrivileges(ctx context.Context, p privateSetter, privs []string) diag.Diagnostics {
	if p == nil {
		return nil
	}
	if len(privs) == 0 {
		return p.SetKey(ctx, allPrivilegesKey, nil)
	}
	raw, err := json.Marshal(privs)
	if err != nil {
		var diags diag.Diagnostics
		diags.AddError("Store ALL privileges failed", err.Error())
		return diags
	}
	return p.SetKey(ctx, allPrivilegesKey, raw)
}

// recordAllPrivileges records, after a grant, the rows ALL expanded to. Without
// ALL in privileges the record is removed.
func recordAllPrivileges(ctx context.Context, db *sql.DB, p privateSetter, grantee, objectType, target string, privileges []string) diag.Diagnostics {
	for _, priv := range privileges {
		if strings.ToUpper(priv) != "ALL" {
			continue
		}
		rows, err := objectPrivilegeRows(ctx, db, grantee, objectType, target)
		if err != nil {
			var diags diag.Diagnostics
			diags.AddError("Read ALL privileges failed", err.Error())
			return diags
		}
		return storeAllPrivileges(ctx, p, rows)
	}
	return storeAllPrivileges(ctx, p, nil)
}
