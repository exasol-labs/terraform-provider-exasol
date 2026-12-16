//go:build integration

package resources_test

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"terraform-provider-exasol/internal/exasolclient"
	"terraform-provider-exasol/internal/provider"

	"github.com/exasol/exasol-driver-go"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// --- Test infrastructure ---

var testAccProtoV6ProviderFactories = map[string]func() (tfprotov6.ProviderServer, error){
	"exasol": providerserver.NewProtocol6WithError(provider.New("test")()),
}

func providerConfig() string {
	host := envOrDefault("EXASOL_HOST", "localhost")
	port := envOrDefault("EXASOL_PORT", "8563")
	user := envOrDefault("EXASOL_USER", "sys")
	password := envOrDefault("EXASOL_PASSWORD", "exasol")

	return `
provider "exasol" {
  host                        = "` + host + `"
  port                        = ` + port + `
  user                        = "` + user + `"
  password                    = "` + password + `"
  validate_server_certificate = false
}
`
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func testAccPreCheck(t *testing.T) {
	t.Helper()
	db := testAccDB(t)
	defer db.Close()
}

func testAccDB(t *testing.T) *sql.DB {
	t.Helper()
	host := envOrDefault("EXASOL_HOST", "localhost")
	user := envOrDefault("EXASOL_USER", "sys")
	password := envOrDefault("EXASOL_PASSWORD", "exasol")

	dsn := exasol.NewConfig(user, password).
		Host(host).
		Port(8563).
		ValidateServerCertificate(false).
		String()

	db, err := sql.Open("exasol", dsn)
	if err != nil {
		t.Fatalf("Failed to open database: %v", err)
	}
	if err := db.PingContext(context.Background()); err != nil {
		t.Fatalf("Exasol not reachable (is Docker container running?): %v", err)
	}
	return db
}

// --- CheckDestroy functions ---

func testAccCheckRoleDestroy(s *terraform.State) error {
	db := mustOpenDB()
	defer db.Close()
	for _, rs := range s.RootModule().Resources {
		if rs.Type != "exasol_role" {
			continue
		}
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM EXA_DBA_ROLES WHERE ROLE_NAME = ?`, rs.Primary.ID).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return fmt.Errorf("role %s still exists after destroy", rs.Primary.ID)
		}
	}
	return nil
}

func testAccCheckUserDestroy(s *terraform.State) error {
	db := mustOpenDB()
	defer db.Close()
	for _, rs := range s.RootModule().Resources {
		if rs.Type != "exasol_user" {
			continue
		}
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM EXA_DBA_USERS WHERE USER_NAME = ?`, rs.Primary.ID).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return fmt.Errorf("user %s still exists after destroy", rs.Primary.ID)
		}
	}
	return nil
}

func testAccCheckSchemaDestroy(s *terraform.State) error {
	db := mustOpenDB()
	defer db.Close()
	for _, rs := range s.RootModule().Resources {
		if rs.Type != "exasol_schema" {
			continue
		}
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM EXA_DBA_SCHEMAS WHERE SCHEMA_NAME = ?`, rs.Primary.ID).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return fmt.Errorf("schema %s still exists after destroy", rs.Primary.ID)
		}
	}
	return nil
}

func testAccCheckConnectionDestroy(s *terraform.State) error {
	db := mustOpenDB()
	defer db.Close()
	for _, rs := range s.RootModule().Resources {
		if rs.Type != "exasol_connection" {
			continue
		}
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM EXA_DBA_CONNECTIONS WHERE CONNECTION_NAME = ?`, rs.Primary.ID).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return fmt.Errorf("connection %s still exists after destroy", rs.Primary.ID)
		}
	}
	return nil
}

func testAccCheckSystemPrivilegeDestroy(s *terraform.State) error {
	db := mustOpenDB()
	defer db.Close()
	for _, rs := range s.RootModule().Resources {
		if rs.Type != "exasol_system_privilege" {
			continue
		}
		// ID format: GRANTEE|PRIVILEGE|ADMIN_OPTION - parse and query by fields
		parts := strings.SplitN(rs.Primary.ID, "|", 3)
		if len(parts) < 2 {
			continue
		}
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM EXA_DBA_SYS_PRIVS WHERE GRANTEE = ? AND PRIVILEGE = ?`, parts[0], parts[1]).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return fmt.Errorf("system privilege %s still exists after destroy", rs.Primary.ID)
		}
	}
	return nil
}

func testAccCheckRoleGrantDestroy(s *terraform.State) error {
	db := mustOpenDB()
	defer db.Close()
	for _, rs := range s.RootModule().Resources {
		if rs.Type != "exasol_role_grant" {
			continue
		}
		// ID format: ROLE|GRANTEE|ADMIN_OPTION - parse and query by fields
		parts := strings.SplitN(rs.Primary.ID, "|", 3)
		if len(parts) < 2 {
			continue
		}
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM EXA_DBA_ROLE_PRIVS WHERE GRANTED_ROLE = ? AND GRANTEE = ?`, parts[0], parts[1]).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return fmt.Errorf("role grant %s still exists after destroy", rs.Primary.ID)
		}
	}
	return nil
}

func testAccCheckObjectPrivilegeDestroy(s *terraform.State) error {
	db := mustOpenDB()
	defer db.Close()
	for _, rs := range s.RootModule().Resources {
		if rs.Type != "exasol_object_privilege" {
			continue
		}
		// ID format: GRANTEE|PRIVILEGES|OBJECT_TYPE|OBJECT_NAME
		parts := strings.SplitN(rs.Primary.ID, "|", 4)
		if len(parts) < 4 {
			continue
		}
		// SCHEMA.TABLE is stored as OBJECT_SCHEMA + OBJECT_NAME
		schema, name := "", parts[3]
		if i := strings.Index(name, "."); i >= 0 {
			schema, name = name[:i], name[i+1:]
		}
		query := `SELECT COUNT(*) FROM EXA_DBA_OBJ_PRIVS WHERE GRANTEE = ? AND OBJECT_TYPE = ? AND OBJECT_NAME = ?`
		args := []any{parts[0], parts[2], name}
		if schema != "" {
			query += ` AND OBJECT_SCHEMA = ?`
			args = append(args, schema)
		}
		var count int
		if err := db.QueryRow(query, args...).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return fmt.Errorf("object privilege %s still exists after destroy", rs.Primary.ID)
		}
	}
	return nil
}

func testAccCheckImpersonationGrantDestroy(s *terraform.State) error {
	db := mustOpenDB()
	defer db.Close()
	for _, rs := range s.RootModule().Resources {
		if rs.Type != "exasol_user_impersonation_grant" && rs.Type != "exasol_role_impersonation_grant" {
			continue
		}
		parts := strings.SplitN(rs.Primary.ID, "|", 2)
		if len(parts) < 2 {
			continue
		}
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM EXA_DBA_IMPERSONATION_PRIVS WHERE GRANTEE = ? AND IMPERSONATION_ON = ?`, parts[0], parts[1]).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return fmt.Errorf("impersonation grant %s still exists after destroy", rs.Primary.ID)
		}
	}
	return nil
}

func testAccCheckConnectionGrantDestroy(s *terraform.State) error {
	db := mustOpenDB()
	defer db.Close()
	for _, rs := range s.RootModule().Resources {
		if rs.Type != "exasol_connection_grant" {
			continue
		}
		// ID format: CONNECTION_NAME|GRANTEE - parse and query by fields
		parts := strings.SplitN(rs.Primary.ID, "|", 2)
		if len(parts) < 2 {
			continue
		}
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM EXA_DBA_CONNECTION_PRIVS WHERE GRANTED_CONNECTION = ? AND GRANTEE = ?`, parts[0], parts[1]).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return fmt.Errorf("connection grant %s still exists after destroy", rs.Primary.ID)
		}
	}
	return nil
}

func mustOpenDB() *sql.DB {
	return openDBAs(
		envOrDefault("EXASOL_USER", "sys"),
		envOrDefault("EXASOL_PASSWORD", "exasol"),
	)
}

func openDBAs(user, password string) *sql.DB {
	host := envOrDefault("EXASOL_HOST", "localhost")

	dsn := exasol.NewConfig(user, password).
		Host(host).
		Port(8563).
		ValidateServerCertificate(false).
		String()

	db, err := sql.Open("exasol", dsn)
	if err != nil {
		panic(fmt.Sprintf("CheckDestroy: failed to open database: %v", err))
	}
	return db
}

func testAccCheckImpersonationEnforcement(_ *terraform.State) error {
	allowedDB := openDBAs("ACC_IMPERSONATION_LOGIN", "login-password")
	defer allowedDB.Close()
	if _, err := allowedDB.Exec(`IMPERSONATE ACC_IMPERSONATION_ALLOWED`); err != nil {
		return fmt.Errorf("allowed impersonation failed: %w", err)
	}
	return nil
}

func testAccCheckImpersonationEnforcementAfterUpdate(_ *terraform.State) error {
	allowedDB := openDBAs("ACC_IMPERSONATION_LOGIN", "login-password")
	defer allowedDB.Close()
	if _, err := allowedDB.Exec(`IMPERSONATE ACC_IMPERSONATION_DENIED`); err != nil {
		return fmt.Errorf("updated impersonation failed: %w", err)
	}

	deniedDB := openDBAs("ACC_IMPERSONATION_LOGIN", "login-password")
	defer deniedDB.Close()
	if _, err := deniedDB.Exec(`IMPERSONATE ACC_IMPERSONATION_ALLOWED`); err == nil {
		return fmt.Errorf("replaced impersonation grant was not revoked")
	}
	return nil
}

func testAccCheckRoleImpersonationEnforcement(_ *terraform.State) error {
	db := openDBAs("ACC_IMPERSONATION_LOGIN", "login-password")
	defer db.Close()
	if _, err := db.Exec(`IMPERSONATE ACC_IMPERSONATION_DENIED`); err != nil {
		return fmt.Errorf("role-based impersonation failed: %w", err)
	}
	return nil
}

// --- Role: create, rename (update in-place), import ---

func TestAccRole_FullLifecycle(t *testing.T) {
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckRoleDestroy,
		Steps: []resource.TestStep{
			{
				Config: providerConfig() + `
resource "exasol_role" "test" {
  name = "ACC_ROLE_LIFECYCLE_V1"
}`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("exasol_role.test", "name", "ACC_ROLE_LIFECYCLE_V1"),
					resource.TestCheckResourceAttr("exasol_role.test", "id", "ACC_ROLE_LIFECYCLE_V1"),
				),
			},
			// Rename: assert update in-place, NOT destroy+create
			{
				Config: providerConfig() + `
resource "exasol_role" "test" {
  name = "ACC_ROLE_LIFECYCLE_V2"
}`,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("exasol_role.test", plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("exasol_role.test", "name", "ACC_ROLE_LIFECYCLE_V2"),
					resource.TestCheckResourceAttr("exasol_role.test", "id", "ACC_ROLE_LIFECYCLE_V2"),
				),
			},
			// Import
			{
				ResourceName:      "exasol_role.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// --- User: create, rename (update in-place), import ---

func TestAccUser_FullLifecycle(t *testing.T) {
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckUserDestroy,
		Steps: []resource.TestStep{
			{
				Config: providerConfig() + `
resource "exasol_user" "test" {
  name      = "ACC_USER_LIFECYCLE_V1"
  auth_type = "PASSWORD"
  password  = "TestPass123"
}`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("exasol_user.test", "name", "ACC_USER_LIFECYCLE_V1"),
					resource.TestCheckResourceAttr("exasol_user.test", "id", "ACC_USER_LIFECYCLE_V1"),
					resource.TestCheckResourceAttr("exasol_user.test", "auth_type", "PASSWORD"),
				),
			},
			// Rename: assert update in-place
			{
				Config: providerConfig() + `
resource "exasol_user" "test" {
  name      = "ACC_USER_LIFECYCLE_V2"
  auth_type = "PASSWORD"
  password  = "TestPass123"
}`,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("exasol_user.test", plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("exasol_user.test", "name", "ACC_USER_LIFECYCLE_V2"),
					resource.TestCheckResourceAttr("exasol_user.test", "id", "ACC_USER_LIFECYCLE_V2"),
				),
			},
			// Import (password is write-only; auth_type is inferred from DB)
			{
				ResourceName:            "exasol_user.test",
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"password"},
			},
		},
	})
}

// --- User: login only through an explicit CREATE SESSION grant ---

func TestAccUser_NoImplicitCreateSession(t *testing.T) {
	user := `
resource "exasol_user" "test" {
  name      = "ACC_USER_NO_SESSION"
  auth_type = "PASSWORD"
  password  = "TestPass123"
}`
	session := `
resource "exasol_system_privilege" "session" {
  grantee   = exasol_user.test.name
  privilege = "CREATE SESSION"
}`
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckUserDestroy,
		Steps: []resource.TestStep{
			// CREATE USER only: no system privilege, login refused
			{
				Config: providerConfig() + user,
				Check:  testAccCheckUserLogin("ACC_USER_NO_SESSION", "TestPass123", false),
			},
			// Explicit grant: login works
			{
				Config: providerConfig() + user + session,
				Check:  testAccCheckUserLogin("ACC_USER_NO_SESSION", "TestPass123", true),
			},
			// Grant removed: REVOKE, login refused again, user kept
			{
				Config: providerConfig() + user,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("exasol_user.test", "id", "ACC_USER_NO_SESSION"),
					testAccCheckUserLogin("ACC_USER_NO_SESSION", "TestPass123", false),
				),
			},
		},
	})
}

// Renaming a user must keep every grant that references it: Exasol moves
// privileges, role grants and impersonation rights to the new name.
func TestAccUser_RenameWithGrants(t *testing.T) {
	config := func(name string) string {
		return providerConfig() + fmt.Sprintf(`
resource "exasol_user" "u" {
  name      = %q
  auth_type = "PASSWORD"
  password  = "TestPass123"
}
resource "exasol_system_privilege" "session" {
  grantee   = exasol_user.u.name
  privilege = "CREATE SESSION"
}
resource "exasol_role" "r" {
  name = "ACC_RENAME_ROLE"
}
resource "exasol_role_grant" "r" {
  role    = exasol_role.r.name
  grantee = exasol_user.u.name
}
resource "exasol_schema" "s" {
  name = "ACC_RENAME_SCHEMA"
}
resource "exasol_object_privilege" "s" {
  grantee     = exasol_user.u.name
  privileges  = ["SELECT"]
  object_type = "SCHEMA"
  object_name = exasol_schema.s.name
}
resource "exasol_connection" "c" {
  name = "ACC_RENAME_CONN"
  to   = "localhost:8563"
}
resource "exasol_connection_grant" "c" {
  connection_name = exasol_connection.c.name
  grantee         = exasol_user.u.name
}
resource "exasol_user" "other" {
  name      = "ACC_RENAME_OTHER"
  auth_type = "PASSWORD"
  password  = "TestPass123"
}
resource "exasol_user_impersonation_grant" "as_grantee" {
  grantee = exasol_user.u.name
  target  = exasol_user.other.name
}
resource "exasol_user_impersonation_grant" "as_target" {
  grantee = exasol_role.r.name
  target  = exasol_user.u.name
}`, name)
	}
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckUserDestroy,
		Steps: []resource.TestStep{
			{
				Config: config("ACC_RENAME_A"),
				Check:  testAccCheckUserLogin("ACC_RENAME_A", "TestPass123", true),
			},
			{
				Config: config("ACC_RENAME_B"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("exasol_user.u", plancheck.ResourceActionUpdate),
					},
				},
				Check: testAccCheckUserLogin("ACC_RENAME_B", "TestPass123", true),
			},
		},
	})
}

// Renaming a role, schema and connection must keep every grant that
// references them, as grantee, granted role, object or impersonation target.
func TestAccRename_RoleSchemaConnection(t *testing.T) {
	db := testAccDB(t)
	t.Cleanup(func() { db.Close() })
	config := func(suffix string) string {
		return providerConfig() + fmt.Sprintf(`
resource "exasol_role" "r" {
  name = "ACC_REN_ROLE_%[1]s"
}
resource "exasol_role" "inner" {
  name = "ACC_REN_INNER_%[1]s"
}
resource "exasol_user" "u" {
  name      = "ACC_REN_USER"
  auth_type = "PASSWORD"
  password  = "TestPass123"
}
resource "exasol_user" "other" {
  name      = "ACC_REN_OTHER"
  auth_type = "PASSWORD"
  password  = "TestPass123"
}
resource "exasol_schema" "s" {
  name = "ACC_REN_SCHEMA_%[1]s"
}
resource "exasol_connection" "c" {
  name = "ACC_REN_CONN_%[1]s"
  to   = "localhost:8563"
}
resource "exasol_role_grant" "r_to_user" {
  role    = exasol_role.r.name
  grantee = exasol_user.u.name
}
resource "exasol_role_grant" "inner_to_r" {
  role              = exasol_role.inner.name
  grantee           = exasol_role.r.name
  with_admin_option = true
}
resource "exasol_system_privilege" "r_create_table" {
  grantee   = exasol_role.r.name
  privilege = "CREATE TABLE"
}
resource "exasol_object_privilege" "r_on_schema" {
  grantee     = exasol_role.r.name
  privileges  = ["SELECT", "INSERT"]
  object_type = "SCHEMA"
  object_name = exasol_schema.s.name
}
resource "exasol_connection_grant" "c_to_r" {
  connection_name = exasol_connection.c.name
  grantee         = exasol_role.r.name
}
resource "exasol_user_impersonation_grant" "r_as_grantee" {
  grantee = exasol_role.r.name
  target  = exasol_user.other.name
}
resource "exasol_role_impersonation_grant" "r_as_target" {
  grantee = exasol_user.u.name
  target  = exasol_role.inner.name
}`, suffix)
	}
	count := func(query string, want int) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			var n int
			if err := db.QueryRow(query).Scan(&n); err != nil {
				return fmt.Errorf("%s: %w", query, err)
			}
			if n != want {
				return fmt.Errorf("%s: got %d, want %d", query, n, want)
			}
			return nil
		}
	}
	grantsOn := func(suffix string) resource.TestCheckFunc {
		return resource.ComposeAggregateTestCheckFunc(
			count(fmt.Sprintf(`SELECT COUNT(*) FROM EXA_DBA_ROLE_PRIVS WHERE GRANTED_ROLE = 'ACC_REN_ROLE_%s' AND GRANTEE = 'ACC_REN_USER'`, suffix), 1),
			count(fmt.Sprintf(`SELECT COUNT(*) FROM EXA_DBA_ROLE_PRIVS WHERE GRANTED_ROLE = 'ACC_REN_INNER_%[1]s' AND GRANTEE = 'ACC_REN_ROLE_%[1]s' AND ADMIN_OPTION IN ('TRUE', 'true', '1')`, suffix), 1),
			count(fmt.Sprintf(`SELECT COUNT(*) FROM EXA_DBA_SYS_PRIVS WHERE GRANTEE = 'ACC_REN_ROLE_%s' AND PRIVILEGE = 'CREATE TABLE'`, suffix), 1),
			count(fmt.Sprintf(`SELECT COUNT(*) FROM EXA_DBA_OBJ_PRIVS WHERE GRANTEE = 'ACC_REN_ROLE_%[1]s' AND OBJECT_TYPE = 'SCHEMA' AND OBJECT_NAME = 'ACC_REN_SCHEMA_%[1]s'`, suffix), 2),
			count(fmt.Sprintf(`SELECT COUNT(*) FROM EXA_DBA_CONNECTION_PRIVS WHERE GRANTED_CONNECTION = 'ACC_REN_CONN_%[1]s' AND GRANTEE = 'ACC_REN_ROLE_%[1]s'`, suffix), 1),
			count(fmt.Sprintf(`SELECT COUNT(*) FROM EXA_DBA_IMPERSONATION_PRIVS WHERE GRANTEE = 'ACC_REN_ROLE_%s' AND IMPERSONATION_ON = 'ACC_REN_OTHER'`, suffix), 1),
			count(fmt.Sprintf(`SELECT COUNT(*) FROM EXA_DBA_IMPERSONATION_PRIVS WHERE GRANTEE = 'ACC_REN_USER' AND IMPERSONATION_ON = 'ACC_REN_INNER_%s'`, suffix), 1),
		)
	}
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckRoleDestroy,
		Steps: []resource.TestStep{
			{
				Config: config("A"),
				Check:  grantsOn("A"),
			},
			{
				Config: config("B"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("exasol_role.r", plancheck.ResourceActionUpdate),
						plancheck.ExpectResourceAction("exasol_role.inner", plancheck.ResourceActionUpdate),
						plancheck.ExpectResourceAction("exasol_schema.s", plancheck.ResourceActionUpdate),
						plancheck.ExpectResourceAction("exasol_connection.c", plancheck.ResourceActionUpdate),
					},
				},
				Check: grantsOn("B"),
			},
		},
	})
}

// A rename combined with a change of the grant itself in the same apply must
// not leave the previous grant behind on the renamed principal.
func TestAccRename_CombinedWithGrantChange(t *testing.T) {
	db := testAccDB(t)
	t.Cleanup(func() { db.Close() })
	type step struct{ suffix, sysPriv, role, conn, target, schema, privs string }
	config := func(st step) string {
		return providerConfig() + fmt.Sprintf(`
resource "exasol_user" "u" {
  name      = "ACC_CMB_USER_%[1]s"
  auth_type = "PASSWORD"
  password  = "TestPass123"
}
resource "exasol_role" "r1" {
  name = "ACC_CMB_R1"
}
resource "exasol_role" "r2" {
  name = "ACC_CMB_R2"
}
resource "exasol_connection" "c1" {
  name = "ACC_CMB_C1"
  to   = "localhost:8563"
}
resource "exasol_connection" "c2" {
  name = "ACC_CMB_C2"
  to   = "localhost:8563"
}
resource "exasol_user" "t1" {
  name      = "ACC_CMB_T1"
  auth_type = "PASSWORD"
  password  = "TestPass123"
}
resource "exasol_user" "t2" {
  name      = "ACC_CMB_T2"
  auth_type = "PASSWORD"
  password  = "TestPass123"
}
resource "exasol_schema" "s1" {
  name = "ACC_CMB_S1"
}
resource "exasol_schema" "s2" {
  name = "ACC_CMB_S2"
}
resource "exasol_system_privilege" "p" {
  grantee   = exasol_user.u.name
  privilege = "%[2]s"
}
resource "exasol_role_grant" "g" {
  role    = exasol_role.%[3]s.name
  grantee = exasol_user.u.name
}
resource "exasol_connection_grant" "c" {
  connection_name = exasol_connection.%[4]s.name
  grantee         = exasol_user.u.name
}
resource "exasol_user_impersonation_grant" "i" {
  grantee = exasol_user.u.name
  target  = exasol_user.%[5]s.name
}
resource "exasol_object_privilege" "o" {
  grantee     = exasol_user.u.name
  privileges  = %[7]s
  object_type = "SCHEMA"
  object_name = exasol_schema.%[6]s.name
}`, st.suffix, st.sysPriv, st.role, st.conn, st.target, st.schema, st.privs)
	}
	// exact compares the full set of grants the renamed user holds.
	exact := func(user string, want map[string]string) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			queries := map[string]string{
				"sys":  `SELECT PRIVILEGE FROM EXA_DBA_SYS_PRIVS WHERE GRANTEE = ? ORDER BY 1`,
				"role": `SELECT GRANTED_ROLE FROM EXA_DBA_ROLE_PRIVS WHERE GRANTEE = ? ORDER BY 1`,
				"conn": `SELECT GRANTED_CONNECTION FROM EXA_DBA_CONNECTION_PRIVS WHERE GRANTEE = ? ORDER BY 1`,
				"imp":  `SELECT IMPERSONATION_ON FROM EXA_DBA_IMPERSONATION_PRIVS WHERE GRANTEE = ? ORDER BY 1`,
				"obj":  `SELECT OBJECT_NAME || ':' || PRIVILEGE FROM EXA_DBA_OBJ_PRIVS WHERE GRANTEE = ? ORDER BY 1`,
			}
			for kind, q := range queries {
				rows, err := db.Query(q, user)
				if err != nil {
					return err
				}
				var got []string
				for rows.Next() {
					var v string
					if err := rows.Scan(&v); err != nil {
						rows.Close()
						return err
					}
					got = append(got, v)
				}
				rows.Close()
				if g := strings.Join(got, ","); g != want[kind] {
					return fmt.Errorf("%s grants of %s: got %q, want %q", kind, user, g, want[kind])
				}
			}
			return nil
		}
	}
	before := step{"A", "CREATE TABLE", "r1", "c1", "t1", "s1", `["SELECT", "INSERT"]`}
	after := step{"B", "CREATE VIEW", "r2", "c2", "t2", "s1", `["SELECT"]`}
	moved := step{"C", "CREATE VIEW", "r2", "c2", "t2", "s2", `["SELECT"]`}
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckUserDestroy,
		Steps: []resource.TestStep{
			{
				Config: config(before),
				Check: exact("ACC_CMB_USER_A", map[string]string{
					"sys": "CREATE TABLE", "role": "ACC_CMB_R1", "conn": "ACC_CMB_C1", "imp": "ACC_CMB_T1",
					"obj": "ACC_CMB_S1:INSERT,ACC_CMB_S1:SELECT",
				}),
			},
			// Rename the user and change every grant in the same apply
			{
				Config: config(after),
				Check: exact("ACC_CMB_USER_B", map[string]string{
					"sys": "CREATE VIEW", "role": "ACC_CMB_R2", "conn": "ACC_CMB_C2", "imp": "ACC_CMB_T2",
					"obj": "ACC_CMB_S1:SELECT",
				}),
			},
			// Rename again and move the object privilege to another schema
			{
				Config: config(moved),
				Check: exact("ACC_CMB_USER_C", map[string]string{
					"sys": "CREATE VIEW", "role": "ACC_CMB_R2", "conn": "ACC_CMB_C2", "imp": "ACC_CMB_T2",
					"obj": "ACC_CMB_S2:SELECT",
				}),
			},
		},
	})
}

// Renaming the granted side (role, connection, impersonation target, schema)
// while switching the grantee must leave nothing on the previous grantee.
func TestAccRename_GrantedSideWhileSwitchingGrantee(t *testing.T) {
	db := testAccDB(t)
	t.Cleanup(func() { db.Close() })
	config := func(suffix, grantee string) string {
		return providerConfig() + fmt.Sprintf(`
resource "exasol_role" "u1" {
  name = "ACC_SWP_U1"
}
resource "exasol_role" "u2" {
  name = "ACC_SWP_U2"
}
resource "exasol_role" "r" {
  name = "ACC_SWP_ROLE_%[1]s"
}
resource "exasol_connection" "c" {
  name = "ACC_SWP_CONN_%[1]s"
  to   = "localhost:8563"
}
resource "exasol_role" "target" {
  name = "ACC_SWP_TARGET_%[1]s"
}
resource "exasol_schema" "s" {
  name = "ACC_SWP_SCHEMA_%[1]s"
}
resource "exasol_role_grant" "g" {
  role    = exasol_role.r.name
  grantee = exasol_role.%[2]s.name
}
resource "exasol_connection_grant" "c" {
  connection_name = exasol_connection.c.name
  grantee         = exasol_role.%[2]s.name
}
resource "exasol_role_impersonation_grant" "i" {
  grantee = exasol_role.%[2]s.name
  target  = exasol_role.target.name
}
resource "exasol_object_privilege" "o" {
  grantee     = exasol_role.%[2]s.name
  privileges  = ["SELECT"]
  object_type = "SCHEMA"
  object_name = exasol_schema.s.name
}`, suffix, grantee)
	}
	holds := func(grantee string, want int) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			var n int
			err := db.QueryRow(`SELECT
  (SELECT COUNT(*) FROM EXA_DBA_ROLE_PRIVS WHERE GRANTEE = ?) +
  (SELECT COUNT(*) FROM EXA_DBA_CONNECTION_PRIVS WHERE GRANTEE = ?) +
  (SELECT COUNT(*) FROM EXA_DBA_IMPERSONATION_PRIVS WHERE GRANTEE = ?) +
  (SELECT COUNT(*) FROM EXA_DBA_OBJ_PRIVS WHERE GRANTEE = ?)`, grantee, grantee, grantee, grantee).Scan(&n)
			if err != nil {
				return err
			}
			if n != want {
				return fmt.Errorf("%s holds %d grants, want %d", grantee, n, want)
			}
			return nil
		}
	}
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckRoleDestroy,
		Steps: []resource.TestStep{
			{
				Config: config("A", "u1"),
				Check:  resource.ComposeAggregateTestCheckFunc(holds("ACC_SWP_U1", 4), holds("ACC_SWP_U2", 0)),
			},
			// Rename the granted side and switch the grantee in one apply
			{
				Config: config("B", "u2"),
				Check:  resource.ComposeAggregateTestCheckFunc(holds("ACC_SWP_U1", 0), holds("ACC_SWP_U2", 4)),
			},
		},
	})
}

// Switching a grant to a principal whose identical grant another resource
// manages, while the previous grantee is renamed, must not revoke that grant.
func TestAccRename_DoesNotRevokeOtherResourcesGrant(t *testing.T) {
	db := testAccDB(t)
	t.Cleanup(func() { db.Close() })
	config := func(aName, p1Grantee, p1Priv string) string {
		return providerConfig() + fmt.Sprintf(`
resource "exasol_user" "a" {
  name      = %q
  auth_type = "PASSWORD"
  password  = "TestPass123"
}
resource "exasol_user" "b" {
  name      = "ACC_OTH_B"
  auth_type = "PASSWORD"
  password  = "TestPass123"
}
resource "exasol_system_privilege" "p1" {
  grantee    = exasol_user.%s.name
  privilege  = %q
  depends_on = [exasol_user.a]
}
resource "exasol_system_privilege" "p2" {
  grantee   = exasol_user.b.name
  privilege = "CREATE TABLE"
}`, aName, p1Grantee, p1Priv)
	}
	privs := func(user, want string) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			rows, err := db.Query(`SELECT PRIVILEGE FROM EXA_DBA_SYS_PRIVS WHERE GRANTEE = ? ORDER BY 1`, user)
			if err != nil {
				return err
			}
			defer rows.Close()
			var got []string
			for rows.Next() {
				var v string
				if err := rows.Scan(&v); err != nil {
					return err
				}
				got = append(got, v)
			}
			if g := strings.Join(got, ","); g != want {
				return fmt.Errorf("system privileges of %s: got %q, want %q", user, g, want)
			}
			return nil
		}
	}
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckUserDestroy,
		Steps: []resource.TestStep{
			{
				Config: config("ACC_OTH_A", "a", "CREATE TABLE"),
				Check:  resource.ComposeAggregateTestCheckFunc(privs("ACC_OTH_A", "CREATE TABLE"), privs("ACC_OTH_B", "CREATE TABLE")),
			},
			// Rename a and move p1 to b with another privilege: p1's moved grant
			// is revoked on the renamed user, p2's identical grant stays on b
			{
				Config: config("ACC_OTH_A2", "b", "CREATE VIEW"),
				Check:  resource.ComposeAggregateTestCheckFunc(privs("ACC_OTH_A2", ""), privs("ACC_OTH_B", "CREATE TABLE,CREATE VIEW")),
			},
			// Rename a again and move p1 to a third principal with the same
			// privilege as before: nothing left on a
			{
				Config: config("ACC_OTH_A3", "a", "CREATE VIEW"),
				Check:  resource.ComposeAggregateTestCheckFunc(privs("ACC_OTH_A3", "CREATE VIEW"), privs("ACC_OTH_B", "CREATE TABLE")),
			},
		},
	})
}

// The previous grantee renamed to a different name than the new grantee: the
// moved grant must be revoked on the renamed user. And an old name reused by a
// new user in the same apply must not lose its own grant.
func TestAccRename_ToOtherNameAndNameReuse(t *testing.T) {
	db := testAccDB(t)
	t.Cleanup(func() { db.Close() })
	privs := func(user, want string) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			rows, err := db.Query(`SELECT PRIVILEGE FROM EXA_DBA_SYS_PRIVS WHERE GRANTEE = ? ORDER BY 1`, user)
			if err != nil {
				return err
			}
			defer rows.Close()
			var got []string
			for rows.Next() {
				var v string
				if err := rows.Scan(&v); err != nil {
					return err
				}
				got = append(got, v)
			}
			if g := strings.Join(got, ","); g != want {
				return fmt.Errorf("system privileges of %s: got %q, want %q", user, g, want)
			}
			return nil
		}
	}
	user := func(res, name string) string {
		return fmt.Sprintf(`
resource "exasol_user" "%s" {
  name      = %q
  auth_type = "PASSWORD"
  password  = "TestPass123"
}`, res, name)
	}
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckUserDestroy,
		Steps: []resource.TestStep{
			{
				Config: providerConfig() + user("a", "ACC_ONR_A") + user("c", "ACC_ONR_C") + `
resource "exasol_system_privilege" "p" {
  grantee   = exasol_user.a.name
  privilege = "CREATE TABLE"
}`,
				Check: resource.ComposeAggregateTestCheckFunc(privs("ACC_ONR_A", "CREATE TABLE"), privs("ACC_ONR_C", "")),
			},
			// a renamed to A2 while p moves to c with the same privilege
			{
				Config: providerConfig() + user("a", "ACC_ONR_A2") + user("c", "ACC_ONR_C") + `
resource "exasol_system_privilege" "p" {
  grantee    = exasol_user.c.name
  privilege  = "CREATE TABLE"
  depends_on = [exasol_user.a]
}`,
				Check: resource.ComposeAggregateTestCheckFunc(privs("ACC_ONR_A2", ""), privs("ACC_ONR_C", "CREATE TABLE")),
			},
			// p follows a back; then a is renamed away and a new user takes
			// a's old name with a grant of its own, all in one apply
			{
				Config: providerConfig() + user("a", "ACC_ONR_A2") + user("c", "ACC_ONR_C") + `
resource "exasol_system_privilege" "p" {
  grantee   = exasol_user.a.name
  privilege = "CREATE TABLE"
}`,
				Check: resource.ComposeAggregateTestCheckFunc(privs("ACC_ONR_A2", "CREATE TABLE"), privs("ACC_ONR_C", "")),
			},
			{
				Config: providerConfig() + user("a", "ACC_ONR_A_OLD") + user("c", "ACC_ONR_C") + `
resource "exasol_user" "reuse" {
  name       = "ACC_ONR_A2"
  auth_type  = "PASSWORD"
  password   = "TestPass123"
  depends_on = [exasol_user.a]
}
resource "exasol_system_privilege" "p" {
  grantee   = exasol_user.a.name
  privilege = "CREATE TABLE"
}
resource "exasol_system_privilege" "p_reuse" {
  grantee   = exasol_user.reuse.name
  privilege = "CREATE TABLE"
}`,
				Check: resource.ComposeAggregateTestCheckFunc(privs("ACC_ONR_A_OLD", "CREATE TABLE"), privs("ACC_ONR_A2", "CREATE TABLE")),
			},
		},
	})
}

// Name swap in one apply: user a is renamed A to C, then user b B to A, and
// the grants move from a to b (whose name is now A, the same string as before)
// while their options change. The grants on C must be revoked. Grants with no
// other attribute (connection, impersonation) get no plan diff in this case,
// so Terraform never updates them: a documented limit.
func TestAccRename_NameSwapSameConfiguredName(t *testing.T) {
	db := testAccDB(t)
	t.Cleanup(func() { db.Close() })
	config := func(aName, bName, holder, admin, privs string) string {
		return providerConfig() + fmt.Sprintf(`
resource "exasol_user" "a" {
  name      = %[1]q
  auth_type = "PASSWORD"
  password  = "TestPass123"
}
resource "exasol_user" "b" {
  name       = %[2]q
  auth_type  = "PASSWORD"
  password   = "TestPass123"
  depends_on = [exasol_user.a]
}
resource "exasol_role" "r" {
  name = "ACC_SWAP_ROLE"
}
resource "exasol_schema" "s" {
  name = "ACC_SWAP_SCHEMA"
}
resource "exasol_system_privilege" "p" {
  grantee           = exasol_user.%[3]s.name
  privilege         = "CREATE TABLE"
  with_admin_option = %[4]s
}
resource "exasol_role_grant" "g" {
  role              = exasol_role.r.name
  grantee           = exasol_user.%[3]s.name
  with_admin_option = %[4]s
}
resource "exasol_object_privilege" "o" {
  grantee     = exasol_user.%[3]s.name
  privileges  = %[5]s
  object_type = "SCHEMA"
  object_name = exasol_schema.s.name
}`, aName, bName, holder, admin, privs)
	}
	grants := func(user, want string) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			var got string
			err := db.QueryRow(`SELECT
  (SELECT COALESCE(GROUP_CONCAT(PRIVILEGE || ':' || ADMIN_OPTION ORDER BY PRIVILEGE), '') FROM EXA_DBA_SYS_PRIVS WHERE GRANTEE = ?) || '|' ||
  (SELECT COALESCE(GROUP_CONCAT(GRANTED_ROLE || ':' || ADMIN_OPTION ORDER BY GRANTED_ROLE), '') FROM EXA_DBA_ROLE_PRIVS WHERE GRANTEE = ?) || '|' ||
  (SELECT COALESCE(GROUP_CONCAT(PRIVILEGE ORDER BY PRIVILEGE), '') FROM EXA_DBA_OBJ_PRIVS WHERE GRANTEE = ?)`,
				user, user, user).Scan(&got)
			if err != nil {
				return err
			}
			got = strings.NewReplacer(":TRUE", ":true", ":FALSE", ":false", ":1", ":true", ":0", ":false").Replace(got)
			if got != want {
				return fmt.Errorf("grants of %s: got %q, want %q", user, got, want)
			}
			return nil
		}
	}
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckUserDestroy,
		Steps: []resource.TestStep{
			{
				Config: config("ACC_SWAP_A", "ACC_SWAP_B", "a", "null", `["SELECT", "INSERT"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					grants("ACC_SWAP_A", "CREATE TABLE:false|ACC_SWAP_ROLE:false|INSERT,SELECT"),
					grants("ACC_SWAP_B", "||"),
				),
			},
			{
				Config: config("ACC_SWAP_C", "ACC_SWAP_A", "b", "true", `["SELECT"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					grants("ACC_SWAP_C", "||"),
					grants("ACC_SWAP_A", "CREATE TABLE:true|ACC_SWAP_ROLE:true|SELECT"),
				),
			},
		},
	})
}

// Renaming a lowercase schema must not affect grants on its uppercase twin:
// quoted schema names are case-sensitive in Exasol.
func TestAccRename_SchemaCaseTwin(t *testing.T) {
	db := testAccDB(t)
	t.Cleanup(func() { db.Close() })
	config := func(lowerName, privs string) string {
		return providerConfig() + fmt.Sprintf(`
resource "exasol_schema" "upper" {
  name = "ACC_TWIN_SCHEMA"
}
resource "exasol_schema" "lower" {
  name = %q
}
resource "exasol_role" "r" {
  name = "ACC_TWIN_ROLE"
}
resource "exasol_object_privilege" "o" {
  grantee     = exasol_role.r.name
  privileges  = %s
  object_type = "SCHEMA"
  object_name = exasol_schema.upper.name
  depends_on  = [exasol_schema.lower]
}`, lowerName, privs)
	}
	privs := func(want string) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			var got string
			if err := db.QueryRow(`SELECT COALESCE(GROUP_CONCAT(OBJECT_NAME || ':' || PRIVILEGE ORDER BY OBJECT_NAME, PRIVILEGE), '') FROM EXA_DBA_OBJ_PRIVS WHERE GRANTEE = 'ACC_TWIN_ROLE'`).Scan(&got); err != nil {
				return err
			}
			if got != want {
				return fmt.Errorf("object privileges of ACC_TWIN_ROLE: got %q, want %q", got, want)
			}
			return nil
		}
	}
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckRoleDestroy,
		Steps: []resource.TestStep{
			{
				Config: config("acc_twin_schema", `["SELECT", "INSERT"]`),
				Check:  privs("ACC_TWIN_SCHEMA:INSERT,ACC_TWIN_SCHEMA:SELECT"),
			},
			// Rename the lowercase twin and drop INSERT on the uppercase schema
			{
				Config: config("acc_twin_schema2", `["SELECT"]`),
				Check:  privs("ACC_TWIN_SCHEMA:SELECT"),
			},
		},
	})
}

// testAccCheckUserLogin checks the user's direct CREATE SESSION grant and
// whether a login with the given password succeeds.
func testAccCheckUserLogin(user, password string, wantLogin bool) resource.TestCheckFunc {
	return func(_ *terraform.State) error {
		db := mustOpenDB()
		defer db.Close()
		var n int
		if err := db.QueryRow(
			`SELECT COUNT(*) FROM EXA_DBA_SYS_PRIVS WHERE GRANTEE = ? AND PRIVILEGE = 'CREATE SESSION'`,
			user).Scan(&n); err != nil {
			return fmt.Errorf("query EXA_DBA_SYS_PRIVS: %w", err)
		}
		if wantLogin != (n == 1) {
			return fmt.Errorf("user %s: %d CREATE SESSION grants, want login=%t", user, n, wantLogin)
		}
		userDB := openDBAs(user, password)
		defer userDB.Close()
		err := userDB.Ping()
		if wantLogin && err != nil {
			return fmt.Errorf("user %s: login failed: %w", user, err)
		}
		if !wantLogin && err == nil {
			return fmt.Errorf("user %s: login succeeded without CREATE SESSION", user)
		}
		return nil
	}
}

// --- Read cache ---

// The cache serves a view from one load until Clear, and keys on exact,
// case-sensitive values like the WHERE clauses it replaces.
func TestAccReadCache(t *testing.T) {
	db := testAccDB(t)
	defer db.Close()
	ctx := context.Background()
	const q = `SELECT SCHEMA_NAME, SCHEMA_OWNER FROM EXA_ALL_SCHEMAS`
	for _, stmt := range []string{`DROP SCHEMA IF EXISTS "ACC_READ_CACHE" CASCADE`, `CREATE SCHEMA "ACC_READ_CACHE"`} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { _, _ = db.Exec(`DROP SCHEMA IF EXISTS "ACC_READ_CACHE" CASCADE`) }()

	c := exasolclient.NewReadCache()
	count := func(key string) int {
		t.Helper()
		rows, err := c.Rows(ctx, db, q, key)
		if err != nil {
			t.Fatal(err)
		}
		return len(rows)
	}
	if n := count("ACC_READ_CACHE"); n != 1 {
		t.Fatalf("rows for ACC_READ_CACHE = %d, want 1", n)
	}
	if n := count("acc_read_cache"); n != 0 {
		t.Fatalf("rows for acc_read_cache = %d, want 0 (keys are case-sensitive)", n)
	}
	if _, err := db.Exec(`DROP SCHEMA "ACC_READ_CACHE" CASCADE`); err != nil {
		t.Fatal(err)
	}
	if n := count("ACC_READ_CACHE"); n != 1 {
		t.Fatalf("rows after drop without Clear = %d, want 1 (cached)", n)
	}
	c.Clear()
	if n := count("ACC_READ_CACHE"); n != 0 {
		t.Fatalf("rows after Clear = %d, want 0", n)
	}
	if _, err := c.Rows(ctx, db, `SELECT ROLE_NAME FROM EXA_DBA_ROLES`, "A", "B"); err == nil {
		t.Fatal("more key columns than the query has: want an error")
	}
}

// --- Schema: create, rename, ownership, import ---

func TestAccSchema_FullLifecycle(t *testing.T) {
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSchemaDestroy,
		Steps: []resource.TestStep{
			{
				Config: providerConfig() + `
resource "exasol_schema" "test" {
  name = "ACC_SCHEMA_LIFECYCLE_V1"
}`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("exasol_schema.test", "name", "ACC_SCHEMA_LIFECYCLE_V1"),
					resource.TestCheckResourceAttrSet("exasol_schema.test", "owner"),
				),
			},
			// Rename: assert update in-place
			{
				Config: providerConfig() + `
resource "exasol_schema" "test" {
  name = "ACC_SCHEMA_LIFECYCLE_V2"
}`,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("exasol_schema.test", plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("exasol_schema.test", "name", "ACC_SCHEMA_LIFECYCLE_V2"),
					resource.TestCheckResourceAttrSet("exasol_schema.test", "owner"),
				),
			},
			// Import
			{
				ResourceName:      "exasol_schema.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// A failed owner change must not leave the new schema outside state: the
// next apply would fail with "already exists".
func TestAccSchema_CreateFailureDropsSchema(t *testing.T) {
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSchemaDestroy,
		Steps: []resource.TestStep{
			{
				Config: providerConfig() + `
resource "exasol_schema" "test" {
  name  = "ACC_SCHEMA_CREATE_FAIL"
  owner = "ACC_NO_SUCH_OWNER"
}`,
				ExpectError: regexp.MustCompile(`ALTER SCHEMA CHANGE OWNER failed`),
			},
			{
				Config: providerConfig() + `
resource "exasol_schema" "test" {
  name = "ACC_SCHEMA_CREATE_FAIL"
}`,
				Check: resource.TestCheckResourceAttr("exasol_schema.test", "name", "ACC_SCHEMA_CREATE_FAIL"),
			},
		},
	})
}

// A rename followed by a failed owner change must keep the new name in state,
// so the next run updates the schema instead of trying to create it again.
func TestAccSchema_RenameThenFailureKeepsName(t *testing.T) {
	config := func(name, owner string) string {
		return providerConfig() + fmt.Sprintf(`
resource "exasol_schema" "test" {
  name = %q
%s
}`, name, owner)
	}
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSchemaDestroy,
		Steps: []resource.TestStep{
			{Config: config("ACC_SCHEMA_RENAME_FAIL_V1", "")},
			{
				Config:      config("ACC_SCHEMA_RENAME_FAIL_V2", `  owner = "ACC_NO_SUCH_OWNER"`),
				ExpectError: regexp.MustCompile(`ALTER SCHEMA CHANGE OWNER failed`),
			},
			{
				Config: config("ACC_SCHEMA_RENAME_FAIL_V2", ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("exasol_schema.test", plancheck.ResourceActionNoop),
					},
				},
				Check: resource.TestCheckResourceAttr("exasol_schema.test", "id", "ACC_SCHEMA_RENAME_FAIL_V2"),
			},
		},
	})
}

// A user rename followed by a failed ALTER USER must keep the new name in
// state. Exasol rejects an OpenID subject that another user already has.
func TestAccUser_RenameThenFailureKeepsName(t *testing.T) {
	config := func(name, auth string) string {
		return providerConfig() + fmt.Sprintf(`
resource "exasol_user" "other" {
  name           = "ACC_USER_OID_OWNER"
  auth_type      = "OPENID"
  openid_subject = "acc-dup-subject"
}
resource "exasol_user" "test" {
  name = %q
%s
  depends_on = [exasol_user.other]
}`, name, auth)
	}
	password := `  auth_type = "PASSWORD"
  password  = "Acc_pw_123"`
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckUserDestroy,
		Steps: []resource.TestStep{
			{Config: config("ACC_USER_RENAME_FAIL_V1", password)},
			{
				Config: config("ACC_USER_RENAME_FAIL_V2", `  auth_type      = "OPENID"
  openid_subject = "acc-dup-subject"`),
				ExpectError: regexp.MustCompile(`ALTER USER failed`),
			},
			{
				Config: config("ACC_USER_RENAME_FAIL_V2", password),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("exasol_user.test", plancheck.ResourceActionNoop),
					},
				},
				Check: resource.TestCheckResourceAttr("exasol_user.test", "id", "ACC_USER_RENAME_FAIL_V2"),
			},
		},
	})
}

// Many grants to one grantee run in parallel in Terraform. Exasol rolls back
// parallel statements on the same grantee (40001); the provider must
// serialize them so the apply does not fail.
func TestAccImpersonationGrant_ManyOnOneGrantee(t *testing.T) {
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckImpersonationGrantDestroy,
		Steps: []resource.TestStep{
			{
				Config: providerConfig() + `
resource "exasol_role" "hub" {
  name = "ACC_IMP_HUB"
}
resource "exasol_user" "u" {
  count     = 60
  name      = "ACC_IMP_HUB_USER_${count.index}"
  auth_type = "PASSWORD"
  password  = "Acc_pw_123"
}
resource "exasol_user_impersonation_grant" "g" {
  count   = 60
  grantee = exasol_role.hub.name
  target  = exasol_user.u[count.index].name
}`,
				Check: func(*terraform.State) error {
					db := mustOpenDB()
					defer db.Close()
					var n int
					if err := db.QueryRow(`SELECT COUNT(*) FROM EXA_DBA_IMPERSONATION_PRIVS WHERE GRANTEE = 'ACC_IMP_HUB'`).Scan(&n); err != nil {
						return err
					}
					if n != 60 {
						return fmt.Errorf("impersonation grants on ACC_IMP_HUB = %d, want 60", n)
					}
					return nil
				},
			},
		},
	})
}

func TestAccSchema_WithOwner(t *testing.T) {
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSchemaDestroy,
		Steps: []resource.TestStep{
			{
				Config: providerConfig() + `
resource "exasol_role" "owner" {
  name = "ACC_SCHEMA_OWNER_ROLE"
}
resource "exasol_schema" "test" {
  name  = "ACC_OWNED_SCHEMA"
  owner = exasol_role.owner.name
}`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("exasol_schema.test", "owner", "ACC_SCHEMA_OWNER_ROLE"),
				),
			},
		},
	})
}

func testAccCheckSchemaComment(schemaName, want string) resource.TestCheckFunc {
	return func(_ *terraform.State) error {
		db := mustOpenDB()
		defer db.Close()
		var got sql.NullString
		if err := db.QueryRow(`SELECT SCHEMA_COMMENT FROM EXA_ALL_SCHEMAS WHERE SCHEMA_NAME = ?`, schemaName).Scan(&got); err != nil {
			return err
		}
		if got.String != want {
			return fmt.Errorf("schema %s comment = %q, want %q", schemaName, got.String, want)
		}
		return nil
	}
}

func TestAccSchema_Comment(t *testing.T) {
	config := func(name, comment string) string {
		return providerConfig() + fmt.Sprintf(`
resource "exasol_schema" "test" {
  name = %q
%s
}`, name, comment)
	}
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSchemaDestroy,
		Steps: []resource.TestStep{
			{
				Config:      config("ACC_SCHEMA_COMMENT", `  comment = ""`),
				ExpectError: regexp.MustCompile(`Empty schema comment`),
			},
			{
				Config: config("ACC_SCHEMA_COMMENT", `  comment = "Raw data, don't query"`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("exasol_schema.test", "comment", "Raw data, don't query"),
					testAccCheckSchemaComment("ACC_SCHEMA_COMMENT", "Raw data, don't query"),
				),
			},
			{
				Config:      config("ACC_SCHEMA_COMMENT", fmt.Sprintf("  comment = %q", strings.Repeat("x", 2001))),
				ExpectError: regexp.MustCompile(`Schema comment too long`),
			},
			// A managed comment changed outside Terraform shows as drift
			{
				PreConfig: func() {
					db := mustOpenDB()
					defer db.Close()
					// 2000 characters is the documented Exasol limit
					if _, err := db.Exec(`COMMENT ON SCHEMA "ACC_SCHEMA_COMMENT" IS '` + strings.Repeat("x", 2000) + `'`); err != nil {
						t.Fatal(err)
					}
				},
				Config:             config("ACC_SCHEMA_COMMENT", `  comment = "Raw data, don't query"`),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			// Rename and change comment in one update
			{
				Config: config("ACC_SCHEMA_COMMENT_V2", `  comment = "Staging"`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("exasol_schema.test", plancheck.ResourceActionUpdate),
					},
				},
				Check: testAccCheckSchemaComment("ACC_SCHEMA_COMMENT_V2", "Staging"),
			},
			// Import does not track the comment until the config sets it
			{
				ResourceName:            "exasol_schema.test",
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"comment"},
				ImportStateCheck: func(states []*terraform.InstanceState) error {
					if v, ok := states[0].Attributes["comment"]; ok && v != "" {
						return fmt.Errorf("imported comment = %q, want unset", v)
					}
					return nil
				},
			},
			// Removing the attribute clears the comment
			{
				Config: config("ACC_SCHEMA_COMMENT_V2", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr("exasol_schema.test", "comment"),
					testAccCheckSchemaComment("ACC_SCHEMA_COMMENT_V2", ""),
				),
			},
			// A comment set outside Terraform is left alone while unmanaged
			{
				PreConfig: func() {
					db := mustOpenDB()
					defer db.Close()
					if _, err := db.Exec(`COMMENT ON SCHEMA "ACC_SCHEMA_COMMENT_V2" IS 'set by hand'`); err != nil {
						t.Fatal(err)
					}
				},
				Config:   config("ACC_SCHEMA_COMMENT_V2", ""),
				PlanOnly: true,
			},
		},
	})
}

// Quoted schema names are case-sensitive: the comment must land on the
// lowercase schema, not on an uppercase spelling of it.
func TestAccSchema_CommentLowercase(t *testing.T) {
	config := func(comment string) string {
		return providerConfig() + fmt.Sprintf(`
resource "exasol_schema" "test" {
  name    = "acc_schema_comment_lower"
  comment = %q
}`, comment)
	}
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSchemaDestroy,
		Steps: []resource.TestStep{
			{
				Config: config("lower v1"),
				Check:  testAccCheckSchemaComment("acc_schema_comment_lower", "lower v1"),
			},
			{
				Config: config("lower v2"),
				Check:  testAccCheckSchemaComment("acc_schema_comment_lower", "lower v2"),
			},
		},
	})
}

// --- Connection: create, rename, import ---

func TestAccConnection_FullLifecycle(t *testing.T) {
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckConnectionDestroy,
		Steps: []resource.TestStep{
			{
				Config: providerConfig() + `
resource "exasol_connection" "test" {
  name = "ACC_CONN_LIFECYCLE_V1"
  to   = "localhost:8563"
}`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("exasol_connection.test", "name", "ACC_CONN_LIFECYCLE_V1"),
					resource.TestCheckResourceAttr("exasol_connection.test", "id", "ACC_CONN_LIFECYCLE_V1"),
				),
			},
			// Rename: assert update in-place
			{
				Config: providerConfig() + `
resource "exasol_connection" "test" {
  name = "ACC_CONN_LIFECYCLE_V2"
  to   = "localhost:8563"
}`,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("exasol_connection.test", plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("exasol_connection.test", "name", "ACC_CONN_LIFECYCLE_V2"),
				),
			},
			// Import (password is write-only; to and user are read from DB)
			{
				ResourceName:            "exasol_connection.test",
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"password"},
			},
		},
	})
}

// --- Lowercase names: verify no perpetual drift when config uses non-uppercase ---

func TestAccLowercaseNames_NoDrift(t *testing.T) {
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: providerConfig() + `
resource "exasol_role" "lc" {
  name = "acc_lowercase_role"
}
resource "exasol_user" "lc" {
  name      = "acc_lowercase_user"
  auth_type = "PASSWORD"
  password  = "TestPass123"
}
resource "exasol_schema" "lc" {
  name = "acc_lowercase_schema"
}
resource "exasol_connection" "lc" {
  name = "acc_lowercase_conn"
  to   = "localhost:8563"
}`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("exasol_role.lc", "name", "acc_lowercase_role"),
					resource.TestCheckResourceAttr("exasol_user.lc", "name", "acc_lowercase_user"),
					resource.TestCheckResourceAttr("exasol_schema.lc", "name", "acc_lowercase_schema"),
					resource.TestCheckResourceAttr("exasol_connection.lc", "name", "acc_lowercase_conn"),
				),
				// Drift detection is automatic: post-apply plan must be empty.
				// If any resource uppercases the name in state, this step fails
				// because plan.Name (lowercase) != state.Name (uppercase).
			},
		},
	})
}

// --- Connection with credentials: verify user round-trips through import ---

func TestAccConnection_WithCredentials(t *testing.T) {
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckConnectionDestroy,
		Steps: []resource.TestStep{
			{
				Config: providerConfig() + `
resource "exasol_connection" "cred" {
  name     = "ACC_CONN_CRED"
  to       = "https://bucket.s3.amazonaws.com"
  user     = "AKIAIOSFODNN7EXAMPLE"
  password = "wJalrXUtnFEMI"
}`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("exasol_connection.cred", "to", "https://bucket.s3.amazonaws.com"),
					resource.TestCheckResourceAttr("exasol_connection.cred", "user", "AKIAIOSFODNN7EXAMPLE"),
				),
			},
			// Import: verify to and user are read back from DB
			{
				ResourceName:            "exasol_connection.cred",
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"password"},
			},
		},
	})
}

// --- System Privilege: grant, admin option toggle, import ---

func TestAccSystemPrivilege_FullLifecycle(t *testing.T) {
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSystemPrivilegeDestroy,
		Steps: []resource.TestStep{
			{
				Config: providerConfig() + `
resource "exasol_user" "test" {
  name      = "ACC_SYSPRIV_USER"
  auth_type = "PASSWORD"
  password  = "TestPass123"
}
resource "exasol_system_privilege" "test" {
  grantee   = exasol_user.test.name
  privilege = "CREATE TABLE"
}`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("exasol_system_privilege.test", "privilege", "CREATE TABLE"),
					resource.TestCheckResourceAttr("exasol_system_privilege.test", "grantee", "ACC_SYSPRIV_USER"),
				),
			},
			// Toggle admin option on
			{
				Config: providerConfig() + `
resource "exasol_user" "test" {
  name      = "ACC_SYSPRIV_USER"
  auth_type = "PASSWORD"
  password  = "TestPass123"
}
resource "exasol_system_privilege" "test" {
  grantee           = exasol_user.test.name
  privilege         = "CREATE TABLE"
  with_admin_option = true
}`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("exasol_system_privilege.test", "with_admin_option", "true"),
				),
			},
			// Import
			{
				ResourceName:      "exasol_system_privilege.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// --- Role Grant: grant, admin option, import ---

func TestAccRoleGrant_FullLifecycle(t *testing.T) {
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckRoleGrantDestroy,
		Steps: []resource.TestStep{
			{
				Config: providerConfig() + `
resource "exasol_role" "granted" {
  name = "ACC_ROLEGRANT_ROLE"
}
resource "exasol_user" "grantee" {
  name      = "ACC_ROLEGRANT_USER"
  auth_type = "PASSWORD"
  password  = "TestPass123"
}
resource "exasol_role_grant" "test" {
  role    = exasol_role.granted.name
  grantee = exasol_user.grantee.name
}`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("exasol_role_grant.test", "role", "ACC_ROLEGRANT_ROLE"),
					resource.TestCheckResourceAttr("exasol_role_grant.test", "grantee", "ACC_ROLEGRANT_USER"),
				),
			},
			// Toggle admin option on
			{
				Config: providerConfig() + `
resource "exasol_role" "granted" {
  name = "ACC_ROLEGRANT_ROLE"
}
resource "exasol_user" "grantee" {
  name      = "ACC_ROLEGRANT_USER"
  auth_type = "PASSWORD"
  password  = "TestPass123"
}
resource "exasol_role_grant" "test" {
  role              = exasol_role.granted.name
  grantee           = exasol_user.grantee.name
  with_admin_option = true
}`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("exasol_role_grant.test", "with_admin_option", "true"),
				),
			},
			// Import
			{
				ResourceName:      "exasol_role_grant.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// --- Object Privilege: grant, add privilege ---

// Table grants are stored with OBJECT_SCHEMA and OBJECT_NAME split in
// EXA_DBA_OBJ_PRIVS. Read must find them (no drift) and Delete must revoke them.
func TestAccObjectPrivilege_OnTable(t *testing.T) {
	db := testAccDB(t)
	role := `
resource "exasol_role" "test" {
  name = "ACC_OBJTBL_ROLE"
}`
	grant := `
resource "exasol_object_privilege" "test" {
  grantee     = exasol_role.test.name
  privileges  = ["SELECT"]
  object_type = "TABLE"
  object_name = "ACC_OBJTBL_SCHEMA.T1"
}`
	tablePrivs := func(want int) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			var n int
			if err := db.QueryRow(`SELECT COUNT(*) FROM EXA_DBA_OBJ_PRIVS WHERE GRANTEE = 'ACC_OBJTBL_ROLE' AND OBJECT_SCHEMA = 'ACC_OBJTBL_SCHEMA' AND OBJECT_NAME = 'T1'`).Scan(&n); err != nil {
				return err
			}
			if n != want {
				return fmt.Errorf("table privileges for ACC_OBJTBL_ROLE: got %d, want %d", n, want)
			}
			return nil
		}
	}
	resource.ParallelTest(t, resource.TestCase{
		PreCheck: func() {
			testAccPreCheck(t)
			for _, stmt := range []string{
				`CREATE SCHEMA IF NOT EXISTS ACC_OBJTBL_SCHEMA`,
				`CREATE OR REPLACE TABLE ACC_OBJTBL_SCHEMA.T1 (A INT)`,
				"CREATE OR REPLACE LUA SCALAR SCRIPT ACC_OBJTBL_SCHEMA.S1() RETURNS INT AS\nfunction run(ctx) return 1 end\n/",
			} {
				if _, err := db.Exec(stmt); err != nil {
					t.Fatalf("setup %q: %v", stmt, err)
				}
			}
			t.Cleanup(func() {
				_, _ = db.Exec(`DROP SCHEMA IF EXISTS ACC_OBJTBL_SCHEMA CASCADE`)
				db.Close()
			})
		},
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckObjectPrivilegeDestroy,
		Steps: []resource.TestStep{
			// Grant on a table; the post-apply plan must be empty (no drift)
			{
				Config: providerConfig() + role + grant,
				Check:  tablePrivs(1),
			},
			// Remove the grant only: Delete must revoke it
			{
				Config: providerConfig() + role,
				Check:  tablePrivs(0),
			},
			// ALL on a table, EXECUTE on a script: no drift, and both revoked on removal
			{
				Config: providerConfig() + role + `
resource "exasol_object_privilege" "all" {
  grantee     = exasol_role.test.name
  privileges  = ["ALL"]
  object_type = "TABLE"
  object_name = "ACC_OBJTBL_SCHEMA.T1"
}
resource "exasol_object_privilege" "script" {
  grantee     = exasol_role.test.name
  privileges  = ["EXECUTE"]
  object_type = "SCRIPT"
  object_name = "ACC_OBJTBL_SCHEMA.S1"
}`,
				Check: func(_ *terraform.State) error {
					var n int
					if err := db.QueryRow(`SELECT COUNT(*) FROM EXA_DBA_OBJ_PRIVS WHERE GRANTEE = 'ACC_OBJTBL_ROLE' AND OBJECT_SCHEMA = 'ACC_OBJTBL_SCHEMA' AND OBJECT_NAME = 'S1' AND PRIVILEGE = 'EXECUTE'`).Scan(&n); err != nil {
						return err
					}
					if n != 1 {
						return fmt.Errorf("script EXECUTE grants: got %d, want 1", n)
					}
					return nil
				},
			},
			{
				Config: providerConfig() + role,
				Check: func(_ *terraform.State) error {
					var n int
					if err := db.QueryRow(`SELECT COUNT(*) FROM EXA_DBA_OBJ_PRIVS WHERE GRANTEE = 'ACC_OBJTBL_ROLE'`).Scan(&n); err != nil {
						return err
					}
					if n != 0 {
						return fmt.Errorf("object privileges left for ACC_OBJTBL_ROLE: %d", n)
					}
					return nil
				},
			},
		},
	})
}

// Exasol expands ALL into one row per privilege. Moving an ALL grant to a
// grantee that already holds one of those privileges must still grant ALL.
func TestAccObjectPrivilege_AllToGranteeWithPartialPrivileges(t *testing.T) {
	db := testAccDB(t)
	t.Cleanup(func() { db.Close() })
	config := func(grantee string) string {
		return providerConfig() + fmt.Sprintf(`
resource "exasol_schema" "s" {
  name = "ACC_OBJALL_SCHEMA"
}
resource "exasol_role" "rx" {
  name = "ACC_OBJALL_RX"
}
resource "exasol_role" "ra" {
  name = "ACC_OBJALL_RA"
}
resource "exasol_object_privilege" "all" {
  grantee     = exasol_role.%s.name
  privileges  = ["ALL"]
  object_type = "SCHEMA"
  object_name = exasol_schema.s.name
}`, grantee)
	}
	privCount := func(grantee string) (int, error) {
		var n int
		err := db.QueryRow(`SELECT COUNT(*) FROM EXA_DBA_OBJ_PRIVS WHERE GRANTEE = ? AND OBJECT_TYPE = 'SCHEMA' AND OBJECT_NAME = 'ACC_OBJALL_SCHEMA'`, grantee).Scan(&n)
		return n, err
	}
	var allRows int
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckObjectPrivilegeDestroy,
		Steps: []resource.TestStep{
			{
				Config: config("rx"),
				Check: func(_ *terraform.State) error {
					n, err := privCount("ACC_OBJALL_RX")
					if err != nil {
						return err
					}
					if n < 2 {
						return fmt.Errorf("ALL on schema expanded to %d rows, want at least 2", n)
					}
					allRows = n
					return nil
				},
			},
			{
				PreConfig: func() {
					if _, err := db.Exec(`GRANT SELECT ON SCHEMA ACC_OBJALL_SCHEMA TO ACC_OBJALL_RA`); err != nil {
						t.Fatalf("grant outside Terraform: %v", err)
					}
				},
				Config: config("ra"),
				Check: func(_ *terraform.State) error {
					ra, err := privCount("ACC_OBJALL_RA")
					if err != nil {
						return err
					}
					rx, err := privCount("ACC_OBJALL_RX")
					if err != nil {
						return err
					}
					if ra != allRows || rx != 0 {
						return fmt.Errorf("after moving ALL: RA holds %d (want %d), RX holds %d (want 0)", ra, allRows, rx)
					}
					return nil
				},
			},
		},
	})
}

// Moving a grant WITH ADMIN OPTION to a grantee that already holds it without
// admin option must end with the admin option set.
func TestAccGrant_MoveToGranteeWithoutAdminOption(t *testing.T) {
	db := testAccDB(t)
	t.Cleanup(func() { db.Close() })
	config := func(grantee string) string {
		return providerConfig() + fmt.Sprintf(`
resource "exasol_role" "granted" {
  name = "ACC_ADMMOVE_GRANTED"
}
resource "exasol_role" "rx" {
  name = "ACC_ADMMOVE_RX"
}
resource "exasol_role" "ra" {
  name = "ACC_ADMMOVE_RA"
}
resource "exasol_role_grant" "g" {
  role              = exasol_role.granted.name
  grantee           = exasol_role.%[1]s.name
  with_admin_option = true
}
resource "exasol_system_privilege" "p" {
  grantee           = exasol_role.%[1]s.name
  privilege         = "CREATE TABLE"
  with_admin_option = true
}`, grantee)
	}
	adminRows := func(want int) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			for _, q := range []string{
				`SELECT COUNT(*) FROM EXA_DBA_ROLE_PRIVS WHERE GRANTED_ROLE = 'ACC_ADMMOVE_GRANTED' AND GRANTEE = 'ACC_ADMMOVE_RA' AND ADMIN_OPTION IN ('TRUE', 'true', '1')`,
				`SELECT COUNT(*) FROM EXA_DBA_SYS_PRIVS WHERE PRIVILEGE = 'CREATE TABLE' AND GRANTEE = 'ACC_ADMMOVE_RA' AND ADMIN_OPTION IN ('TRUE', 'true', '1')`,
			} {
				var n int
				if err := db.QueryRow(q).Scan(&n); err != nil {
					return err
				}
				if n != want {
					return fmt.Errorf("%s: got %d, want %d", q, n, want)
				}
			}
			return nil
		}
	}
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckRoleDestroy,
		Steps: []resource.TestStep{
			{
				Config: config("rx"),
				Check:  adminRows(0),
			},
			{
				PreConfig: func() {
					for _, stmt := range []string{
						`GRANT ACC_ADMMOVE_GRANTED TO ACC_ADMMOVE_RA`,
						`GRANT CREATE TABLE TO ACC_ADMMOVE_RA`,
					} {
						if _, err := db.Exec(stmt); err != nil {
							t.Fatalf("grant outside Terraform %q: %v", stmt, err)
						}
					}
				},
				Config: config("ra"),
				Check:  adminRows(1),
			},
		},
	})
}

// An object name stored in lowercase (e.g. by an import) must not make every
// later apply fail on REVOKE: lookups and REVOKE use the same uppercase name.
func TestAccObjectPrivilege_LowercaseNameInState(t *testing.T) {
	db := testAccDB(t)
	t.Cleanup(func() { db.Close() })
	base := providerConfig() + `
resource "exasol_schema" "s" {
  name = "ACC_LCO_SCHEMA"
}
resource "exasol_role" "r" {
  name = "ACC_LCO_ROLE"
}`
	grant := `
resource "exasol_object_privilege" "o" {
  grantee     = exasol_role.r.name
  privileges  = ["USAGE"]
  object_type = "SCHEMA"
  object_name = exasol_schema.s.name
}`
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckObjectPrivilegeDestroy,
		Steps: []resource.TestStep{
			{Config: base},
			// Grant outside Terraform, import it with a lowercase object name
			{
				PreConfig: func() {
					if _, err := db.Exec(`GRANT USAGE ON SCHEMA ACC_LCO_SCHEMA TO ACC_LCO_ROLE`); err != nil {
						t.Fatalf("grant outside Terraform: %v", err)
					}
				},
				Config:             base + grant,
				ResourceName:       "exasol_object_privilege.o",
				ImportState:        true,
				ImportStateId:      "ACC_LCO_ROLE|USAGE|SCHEMA|acc_lco_schema",
				ImportStatePersist: true,
			},
			// The case-only difference is applied without a REVOKE error, and
			// the grant is still there afterwards
			{
				Config: base + grant,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("exasol_object_privilege.o", "object_name", "ACC_LCO_SCHEMA"),
					func(_ *terraform.State) error {
						var n int
						if err := db.QueryRow(`SELECT COUNT(*) FROM EXA_DBA_OBJ_PRIVS WHERE GRANTEE = 'ACC_LCO_ROLE' AND OBJECT_NAME = 'ACC_LCO_SCHEMA' AND PRIVILEGE = 'USAGE'`).Scan(&n); err != nil {
							return err
						}
						if n != 1 {
							return fmt.Errorf("USAGE grants after case-only update: got %d, want 1", n)
						}
						return nil
					},
				),
			},
		},
	})
}

// Same, for the branch where only the privilege list changes: state and
// configuration both keep the lowercase name, and the removed privilege must
// really be revoked.
func TestAccObjectPrivilege_LowercaseNamePrivilegeRemoval(t *testing.T) {
	db := testAccDB(t)
	t.Cleanup(func() { db.Close() })
	base := providerConfig() + `
resource "exasol_schema" "s" {
  name = "ACC_LCR_SCHEMA"
}
resource "exasol_role" "r" {
  name = "ACC_LCR_ROLE"
}`
	grant := func(privs string) string {
		return fmt.Sprintf(`
resource "exasol_object_privilege" "o" {
  grantee     = exasol_role.r.name
  privileges  = %s
  object_type = "SCHEMA"
  object_name = "acc_lcr_schema"
  depends_on  = [exasol_schema.s]
}`, privs)
	}
	privs := func(want string) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			var got string
			if err := db.QueryRow(`SELECT COALESCE(GROUP_CONCAT(PRIVILEGE ORDER BY PRIVILEGE), '') FROM EXA_DBA_OBJ_PRIVS WHERE GRANTEE = 'ACC_LCR_ROLE'`).Scan(&got); err != nil {
				return err
			}
			if got != want {
				return fmt.Errorf("object privileges of ACC_LCR_ROLE: got %q, want %q", got, want)
			}
			return nil
		}
	}
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckObjectPrivilegeDestroy,
		Steps: []resource.TestStep{
			{Config: base},
			// Grant outside Terraform, import with a lowercase object name
			{
				PreConfig: func() {
					for _, stmt := range []string{
						`GRANT SELECT ON SCHEMA ACC_LCR_SCHEMA TO ACC_LCR_ROLE`,
						`GRANT INSERT ON SCHEMA ACC_LCR_SCHEMA TO ACC_LCR_ROLE`,
					} {
						if _, err := db.Exec(stmt); err != nil {
							t.Fatalf("grant outside Terraform %q: %v", stmt, err)
						}
					}
				},
				Config:             base + grant(`["SELECT", "INSERT"]`),
				ResourceName:       "exasol_object_privilege.o",
				ImportState:        true,
				ImportStateId:      "ACC_LCR_ROLE|SELECT,INSERT|SCHEMA|acc_lcr_schema",
				ImportStatePersist: true,
			},
			// Remove INSERT; the name stays lowercase in state and config
			{
				Config: base + grant(`["SELECT"]`),
				Check:  privs("SELECT"),
			},
		},
	})
}

// Grants on case twins "acc_ctw_schema" and "ACC_CTW_SCHEMA" are separate:
// refresh, privilege removal, deletion and moving a grant each touch only the
// configured schema.
func TestAccObjectPrivilege_CaseTwinGrants(t *testing.T) {
	db := testAccDB(t)
	t.Cleanup(func() { db.Close() })
	config := func(lowerGrant, upperTarget, upperPrivs string) string {
		return providerConfig() + `
resource "exasol_schema" "upper" {
  name = "ACC_CTW_SCHEMA"
}
resource "exasol_schema" "lower" {
  name = "acc_ctw_schema"
}
resource "exasol_role" "r" {
  name = "ACC_CTW_ROLE"
}
resource "exasol_object_privilege" "up" {
  grantee     = exasol_role.r.name
  privileges  = ` + upperPrivs + `
  object_type = "SCHEMA"
  object_name = exasol_schema.` + upperTarget + `.name
}` + lowerGrant
	}
	lowerGrant := func(privs string) string {
		return `
resource "exasol_object_privilege" "low" {
  grantee     = exasol_role.r.name
  privileges  = ` + privs + `
  object_type = "SCHEMA"
  object_name = exasol_schema.lower.name
}`
	}
	privs := func(schema, want string) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			// Exasol treats '' as NULL, so no rows yield NULL here
			var got sql.NullString
			if err := db.QueryRow(`SELECT GROUP_CONCAT(PRIVILEGE ORDER BY PRIVILEGE) FROM EXA_DBA_OBJ_PRIVS WHERE GRANTEE = 'ACC_CTW_ROLE' AND OBJECT_NAME = ?`, schema).Scan(&got); err != nil {
				return err
			}
			if got.String != want {
				return fmt.Errorf("privileges on %s: got %q, want %q", schema, got.String, want)
			}
			return nil
		}
	}
	both := `["SELECT", "INSERT"]`
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckRoleDestroy,
		Steps: []resource.TestStep{
			// Grants on both twins; the refresh plan must be empty
			{
				Config: config(lowerGrant(both), "upper", both),
				Check:  resource.ComposeAggregateTestCheckFunc(privs("acc_ctw_schema", "INSERT,SELECT"), privs("ACC_CTW_SCHEMA", "INSERT,SELECT")),
			},
			// Remove INSERT on the lowercase twin only
			{
				Config: config(lowerGrant(`["SELECT"]`), "upper", both),
				Check:  resource.ComposeAggregateTestCheckFunc(privs("acc_ctw_schema", "SELECT"), privs("ACC_CTW_SCHEMA", "INSERT,SELECT")),
			},
			// Delete the lowercase twin's grant
			{
				Config: config("", "upper", both),
				Check:  resource.ComposeAggregateTestCheckFunc(privs("acc_ctw_schema", ""), privs("ACC_CTW_SCHEMA", "INSERT,SELECT")),
			},
			// Move the uppercase grant to the lowercase twin
			{
				Config: config("", "lower", both),
				Check:  resource.ComposeAggregateTestCheckFunc(privs("acc_ctw_schema", "INSERT,SELECT"), privs("ACC_CTW_SCHEMA", "")),
			},
		},
	})
}

// A table grant follows a schema rename in the same apply: the previous
// privilege removed from the list is revoked on the renamed schema's table.
func TestAccObjectPrivilege_TableAfterSchemaRename(t *testing.T) {
	db := testAccDB(t)
	t.Cleanup(func() { db.Close() })
	config := func(schema, privs string) string {
		return providerConfig() + fmt.Sprintf(`
resource "exasol_schema" "s" {
  name = %q
}
resource "exasol_role" "r" {
  name = "ACC_TSR_ROLE"
}
resource "exasol_object_privilege" "t" {
  grantee     = exasol_role.r.name
  privileges  = %s
  object_type = "TABLE"
  object_name = "${exasol_schema.s.name}.T1"
}`, schema, privs)
	}
	privs := func(schema, want string) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			var got sql.NullString
			if err := db.QueryRow(`SELECT GROUP_CONCAT(PRIVILEGE ORDER BY PRIVILEGE) FROM EXA_DBA_OBJ_PRIVS WHERE GRANTEE = 'ACC_TSR_ROLE' AND OBJECT_SCHEMA = ? AND OBJECT_NAME = 'T1'`, schema).Scan(&got); err != nil {
				return err
			}
			if got.String != want {
				return fmt.Errorf("privileges on %s.T1: got %q, want %q", schema, got.String, want)
			}
			return nil
		}
	}
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckRoleDestroy,
		Steps: []resource.TestStep{
			{
				Config: providerConfig() + `
resource "exasol_schema" "s" {
  name = "ACC_TSR_SCHEMA"
}`,
				Check: func(_ *terraform.State) error {
					_, err := db.Exec(`CREATE TABLE ACC_TSR_SCHEMA.T1 (A INT)`)
					return err
				},
			},
			{
				Config: config("ACC_TSR_SCHEMA", `["SELECT", "INSERT"]`),
				Check:  privs("ACC_TSR_SCHEMA", "INSERT,SELECT"),
			},
			// Rename the schema and drop INSERT in the same apply
			{
				Config: config("ACC_TSR_SCHEMA2", `["SELECT"]`),
				Check:  resource.ComposeAggregateTestCheckFunc(privs("ACC_TSR_SCHEMA2", "SELECT"), privs("ACC_TSR_SCHEMA", "")),
			},
		},
	})
}

// objPrivs returns a check that the privileges of role on schema (exact name)
// are want, comma-separated and sorted.
func objPrivs(db *sql.DB, role, schema, want string) resource.TestCheckFunc {
	return func(_ *terraform.State) error {
		// Exasol treats '' as NULL, so no rows yield NULL here
		var got sql.NullString
		if err := db.QueryRow(`SELECT GROUP_CONCAT(PRIVILEGE ORDER BY PRIVILEGE) FROM EXA_DBA_OBJ_PRIVS WHERE GRANTEE = ? AND OBJECT_NAME = ? AND OBJECT_TYPE = 'SCHEMA'`, role, schema).Scan(&got); err != nil {
			return err
		}
		if got.String != want {
			return fmt.Errorf("privileges of %s on %s: got %q, want %q", role, schema, got.String, want)
		}
		return nil
	}
}

// Twin schemas "acc_tdr_s" and "ACC_TDR_S" have identical grants. When the
// lowercase twin is dropped outside Terraform, refresh must not switch its
// grant resource over to the uppercase twin, and removing that resource must
// not revoke the uppercase twin's grant.
func TestAccObjectPrivilege_DroppedTwinKeepsOtherTwin(t *testing.T) {
	db := testAccDB(t)
	grant := func(res, schema string) string {
		return fmt.Sprintf(`
resource "exasol_object_privilege" %q {
  grantee     = exasol_role.r.name
  privileges  = ["SELECT", "INSERT"]
  object_type = "SCHEMA"
  object_name = %q
}`, res, schema)
	}
	role := providerConfig() + `
resource "exasol_role" "r" {
  name = "ACC_TDR_ROLE"
}`
	resource.ParallelTest(t, resource.TestCase{
		PreCheck: func() {
			testAccPreCheck(t)
			for _, stmt := range []string{`CREATE SCHEMA IF NOT EXISTS "acc_tdr_s"`, `CREATE SCHEMA IF NOT EXISTS "ACC_TDR_S"`} {
				if _, err := db.Exec(stmt); err != nil {
					t.Fatalf("setup %q: %v", stmt, err)
				}
			}
			t.Cleanup(func() {
				_, _ = db.Exec(`DROP SCHEMA IF EXISTS "acc_tdr_s" CASCADE`)
				_, _ = db.Exec(`DROP SCHEMA IF EXISTS "ACC_TDR_S" CASCADE`)
				db.Close()
			})
		},
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckRoleDestroy,
		Steps: []resource.TestStep{
			{
				Config: role + grant("low", "acc_tdr_s") + grant("up", "ACC_TDR_S"),
				Check: resource.ComposeAggregateTestCheckFunc(
					objPrivs(db, "ACC_TDR_ROLE", "acc_tdr_s", "INSERT,SELECT"),
					objPrivs(db, "ACC_TDR_ROLE", "ACC_TDR_S", "INSERT,SELECT"),
				),
			},
			// Drop the lowercase twin outside Terraform and remove its resource
			{
				PreConfig: func() {
					if _, err := db.Exec(`DROP SCHEMA "acc_tdr_s" CASCADE`); err != nil {
						t.Fatalf("drop outside Terraform: %v", err)
					}
				},
				Config: role + grant("up", "ACC_TDR_S"),
				Check:  objPrivs(db, "ACC_TDR_ROLE", "ACC_TDR_S", "INSERT,SELECT"),
			},
		},
	})
}

// A grant imported with a lowercase spelling of an uppercase schema follows
// a rename of that schema in the same apply as a privilege change.
func TestAccObjectPrivilege_ImportedSpellingThenSchemaRename(t *testing.T) {
	db := testAccDB(t)
	t.Cleanup(func() { db.Close() })
	config := func(schema, privs string) string {
		return providerConfig() + fmt.Sprintf(`
resource "exasol_schema" "s" {
  name = %q
}
resource "exasol_role" "r" {
  name = "ACC_ISR_ROLE"
}
resource "exasol_object_privilege" "o" {
  grantee     = exasol_role.r.name
  privileges  = %s
  object_type = "SCHEMA"
  object_name = exasol_schema.s.name
}`, schema, privs)
	}
	base := providerConfig() + `
resource "exasol_schema" "s" {
  name = "ACC_ISR_OLD"
}
resource "exasol_role" "r" {
  name = "ACC_ISR_ROLE"
}`
	both := `["SELECT", "INSERT"]`
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckRoleDestroy,
		Steps: []resource.TestStep{
			{Config: base},
			{
				PreConfig: func() {
					for _, stmt := range []string{
						`GRANT SELECT ON SCHEMA ACC_ISR_OLD TO ACC_ISR_ROLE`,
						`GRANT INSERT ON SCHEMA ACC_ISR_OLD TO ACC_ISR_ROLE`,
					} {
						if _, err := db.Exec(stmt); err != nil {
							t.Fatalf("grant outside Terraform %q: %v", stmt, err)
						}
					}
				},
				Config:             config("ACC_ISR_OLD", both),
				ResourceName:       "exasol_object_privilege.o",
				ImportState:        true,
				ImportStateId:      "ACC_ISR_ROLE|SELECT,INSERT|SCHEMA|acc_isr_old",
				ImportStatePersist: true,
			},
			// Rename the schema and drop INSERT in the same apply
			{
				Config: config("ACC_ISR_NEW", `["SELECT"]`),
				Check:  objPrivs(db, "ACC_ISR_ROLE", "ACC_ISR_NEW", "SELECT"),
			},
		},
	})
}

// A grant imported with the spelling "acc_tai_s" for schema ACC_TAI_S stays
// on ACC_TAI_S when a separate schema "acc_tai_s" appears later and only the
// privileges change.
func TestAccObjectPrivilege_CaseTwinAppearsAfterImport(t *testing.T) {
	db := testAccDB(t)
	base := providerConfig() + `
resource "exasol_role" "r" {
  name = "ACC_TAI_ROLE"
}`
	grant := func(privs string) string {
		return fmt.Sprintf(`
resource "exasol_object_privilege" "o" {
  grantee     = exasol_role.r.name
  privileges  = %s
  object_type = "SCHEMA"
  object_name = "acc_tai_s"
}`, privs)
	}
	resource.ParallelTest(t, resource.TestCase{
		PreCheck: func() {
			testAccPreCheck(t)
			if _, err := db.Exec(`CREATE SCHEMA IF NOT EXISTS ACC_TAI_S`); err != nil {
				t.Fatalf("setup: %v", err)
			}
			t.Cleanup(func() {
				_, _ = db.Exec(`DROP SCHEMA IF EXISTS "acc_tai_s" CASCADE`)
				_, _ = db.Exec(`DROP SCHEMA IF EXISTS ACC_TAI_S CASCADE`)
				db.Close()
			})
		},
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckRoleDestroy,
		Steps: []resource.TestStep{
			{Config: base},
			{
				PreConfig: func() {
					if _, err := db.Exec(`GRANT SELECT ON SCHEMA ACC_TAI_S TO ACC_TAI_ROLE`); err != nil {
						t.Fatalf("grant outside Terraform: %v", err)
					}
				},
				Config:             base + grant(`["SELECT"]`),
				ResourceName:       "exasol_object_privilege.o",
				ImportState:        true,
				ImportStateId:      "ACC_TAI_ROLE|SELECT|SCHEMA|acc_tai_s",
				ImportStatePersist: true,
			},
			// Refresh resolves and remembers ACC_TAI_S
			{
				Config: base + grant(`["SELECT"]`),
				Check:  objPrivs(db, "ACC_TAI_ROLE", "ACC_TAI_S", "SELECT"),
			},
			// The lowercase twin appears; only the privileges change
			{
				PreConfig: func() {
					if _, err := db.Exec(`CREATE SCHEMA "acc_tai_s"`); err != nil {
						t.Fatalf("create twin: %v", err)
					}
				},
				Config: base + grant(`["SELECT", "INSERT"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					objPrivs(db, "ACC_TAI_ROLE", "ACC_TAI_S", "INSERT,SELECT"),
					objPrivs(db, "ACC_TAI_ROLE", "acc_tai_s", ""),
				),
			},
		},
	})
}

// Schema swap with an unchanged spelling: schema a is renamed S to S2, then
// schema b B to S, and the grant moves from a to b while dropping INSERT.
// object_name stays "ACC_SWS_S", but it names schema b now.
func TestAccObjectPrivilege_SchemaSwapSameSpelling(t *testing.T) {
	db := testAccDB(t)
	t.Cleanup(func() { db.Close() })
	config := func(aName, bName, holder, privs string) string {
		return providerConfig() + fmt.Sprintf(`
resource "exasol_schema" "a" {
  name = %q
}
resource "exasol_schema" "b" {
  name       = %q
  depends_on = [exasol_schema.a]
}
resource "exasol_role" "r" {
  name = "ACC_SWS_ROLE"
}
resource "exasol_object_privilege" "o" {
  grantee     = exasol_role.r.name
  privileges  = %s
  object_type = "SCHEMA"
  object_name = exasol_schema.%s.name
}`, aName, bName, privs, holder)
	}
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckRoleDestroy,
		Steps: []resource.TestStep{
			{
				Config: config("ACC_SWS_S", "ACC_SWS_B", "a", `["SELECT", "INSERT"]`),
				Check:  objPrivs(db, "ACC_SWS_ROLE", "ACC_SWS_S", "INSERT,SELECT"),
			},
			{
				Config: config("ACC_SWS_S2", "ACC_SWS_S", "b", `["SELECT"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					objPrivs(db, "ACC_SWS_ROLE", "ACC_SWS_S2", ""),
					objPrivs(db, "ACC_SWS_ROLE", "ACC_SWS_S", "SELECT"),
				),
			},
		},
	})
}

// An imported spelling "acc_crs" resolved to schema ACC_CRS; the schema is then
// renamed to exactly that spelling while INSERT is dropped. The grant must end
// up on the renamed schema with SELECT only.
func TestAccObjectPrivilege_RenameToImportedSpelling(t *testing.T) {
	db := testAccDB(t)
	t.Cleanup(func() { db.Close() })
	config := func(schema, privs string) string {
		return providerConfig() + fmt.Sprintf(`
resource "exasol_schema" "s" {
  name = %q
}
resource "exasol_role" "r" {
  name = "ACC_CRS_ROLE"
}
resource "exasol_object_privilege" "o" {
  grantee     = exasol_role.r.name
  privileges  = %s
  object_type = "SCHEMA"
  object_name = "acc_crs"
  depends_on  = [exasol_schema.s]
}`, schema, privs)
	}
	base := providerConfig() + `
resource "exasol_schema" "s" {
  name = "ACC_CRS"
}
resource "exasol_role" "r" {
  name = "ACC_CRS_ROLE"
}`
	both := `["SELECT", "INSERT"]`
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckRoleDestroy,
		Steps: []resource.TestStep{
			{Config: base},
			{
				PreConfig: func() {
					for _, stmt := range []string{
						`GRANT SELECT ON SCHEMA ACC_CRS TO ACC_CRS_ROLE`,
						`GRANT INSERT ON SCHEMA ACC_CRS TO ACC_CRS_ROLE`,
					} {
						if _, err := db.Exec(stmt); err != nil {
							t.Fatalf("grant outside Terraform %q: %v", stmt, err)
						}
					}
				},
				Config:             config("ACC_CRS", both),
				ResourceName:       "exasol_object_privilege.o",
				ImportState:        true,
				ImportStateId:      "ACC_CRS_ROLE|SELECT,INSERT|SCHEMA|acc_crs",
				ImportStatePersist: true,
			},
			// Refresh remembers ACC_CRS
			{
				Config: config("ACC_CRS", both),
				Check:  objPrivs(db, "ACC_CRS_ROLE", "ACC_CRS", "INSERT,SELECT"),
			},
			// Rename ACC_CRS to "acc_crs" and drop INSERT in the same apply
			{
				Config: config("acc_crs", `["SELECT"]`),
				Check:  objPrivs(db, "ACC_CRS_ROLE", "acc_crs", "SELECT"),
			},
		},
	})
}

// Imported spelling plus schema swap: "acc_iss" was imported for schema
// ACC_ISS; in one apply ACC_ISS is renamed to ACC_ISS_T and schema b to
// "acc_iss", and the grant moves to b with SELECT only.
func TestAccObjectPrivilege_ImportedSpellingSchemaSwap(t *testing.T) {
	db := testAccDB(t)
	t.Cleanup(func() { db.Close() })
	config := func(aName, bName, privs string) string {
		return providerConfig() + fmt.Sprintf(`
resource "exasol_schema" "a" {
  name = %q
}
resource "exasol_schema" "b" {
  name       = %q
  depends_on = [exasol_schema.a]
}
resource "exasol_role" "r" {
  name = "ACC_ISS_ROLE"
}
resource "exasol_object_privilege" "o" {
  grantee     = exasol_role.r.name
  privileges  = %s
  object_type = "SCHEMA"
  object_name = "acc_iss"
  depends_on  = [exasol_schema.b]
}`, aName, bName, privs)
	}
	both := `["SELECT", "INSERT"]`
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckRoleDestroy,
		Steps: []resource.TestStep{
			{Config: providerConfig() + `
resource "exasol_schema" "a" {
  name = "ACC_ISS"
}
resource "exasol_schema" "b" {
  name       = "ACC_ISS_B"
  depends_on = [exasol_schema.a]
}
resource "exasol_role" "r" {
  name = "ACC_ISS_ROLE"
}`},
			{
				PreConfig: func() {
					for _, stmt := range []string{
						`GRANT SELECT ON SCHEMA ACC_ISS TO ACC_ISS_ROLE`,
						`GRANT INSERT ON SCHEMA ACC_ISS TO ACC_ISS_ROLE`,
					} {
						if _, err := db.Exec(stmt); err != nil {
							t.Fatalf("grant outside Terraform %q: %v", stmt, err)
						}
					}
				},
				Config:             config("ACC_ISS", "ACC_ISS_B", both),
				ResourceName:       "exasol_object_privilege.o",
				ImportState:        true,
				ImportStateId:      "ACC_ISS_ROLE|SELECT,INSERT|SCHEMA|acc_iss",
				ImportStatePersist: true,
			},
			{
				Config: config("ACC_ISS", "ACC_ISS_B", both),
				Check:  objPrivs(db, "ACC_ISS_ROLE", "ACC_ISS", "INSERT,SELECT"),
			},
			{
				Config: config("ACC_ISS_T", "acc_iss", `["SELECT"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					objPrivs(db, "ACC_ISS_ROLE", "ACC_ISS_T", ""),
					objPrivs(db, "ACC_ISS_ROLE", "acc_iss", "SELECT"),
				),
			},
		},
	})
}

// Moving a grant to an endpoint that does not exist must fail before any
// REVOKE, so the existing grant stays. Covers all grant resources.
func TestAccGrant_MissingNewEndpointKeepsOldGrant(t *testing.T) {
	db := testAccDB(t)
	t.Cleanup(func() { db.Close() })
	config := func(grantee, role, conn, target, schema string) string {
		return providerConfig() + fmt.Sprintf(`
resource "exasol_user" "u" {
  name      = "ACC_MNE_USER"
  auth_type = "PASSWORD"
  password  = "TestPass123"
}
resource "exasol_user" "t" {
  name      = "ACC_MNE_TARGET"
  auth_type = "PASSWORD"
  password  = "TestPass123"
}
resource "exasol_role" "r" {
  name = "ACC_MNE_ROLE"
}
resource "exasol_connection" "c" {
  name = "ACC_MNE_CONN"
  to   = "localhost:8563"
}
resource "exasol_schema" "s" {
  name = "ACC_MNE_SCHEMA"
}
resource "exasol_system_privilege" "p" {
  grantee    = %[1]q
  privilege  = "CREATE TABLE"
  depends_on = [exasol_user.u]
}
resource "exasol_role_grant" "g" {
  role       = %[2]q
  grantee    = exasol_user.u.name
  depends_on = [exasol_role.r]
}
resource "exasol_connection_grant" "cg" {
  connection_name = %[3]q
  grantee         = exasol_user.u.name
  depends_on      = [exasol_connection.c]
}
resource "exasol_user_impersonation_grant" "i" {
  grantee    = %[1]q
  target     = %[4]q
  depends_on = [exasol_user.u, exasol_user.t]
}
resource "exasol_object_privilege" "o" {
  grantee     = exasol_user.u.name
  privileges  = ["SELECT"]
  object_type = "SCHEMA"
  object_name = %[5]q
  depends_on  = [exasol_schema.s]
}`, grantee, role, conn, target, schema)
	}
	good := config("ACC_MNE_USER", "ACC_MNE_ROLE", "ACC_MNE_CONN", "ACC_MNE_TARGET", "ACC_MNE_SCHEMA")
	held := func(_ *terraform.State) error {
		var n int
		err := db.QueryRow(`SELECT
  (SELECT COUNT(*) FROM EXA_DBA_SYS_PRIVS WHERE GRANTEE = 'ACC_MNE_USER' AND PRIVILEGE = 'CREATE TABLE') +
  (SELECT COUNT(*) FROM EXA_DBA_ROLE_PRIVS WHERE GRANTEE = 'ACC_MNE_USER' AND GRANTED_ROLE = 'ACC_MNE_ROLE') +
  (SELECT COUNT(*) FROM EXA_DBA_CONNECTION_PRIVS WHERE GRANTEE = 'ACC_MNE_USER' AND GRANTED_CONNECTION = 'ACC_MNE_CONN') +
  (SELECT COUNT(*) FROM EXA_DBA_IMPERSONATION_PRIVS WHERE GRANTEE = 'ACC_MNE_USER' AND IMPERSONATION_ON = 'ACC_MNE_TARGET') +
  (SELECT COUNT(*) FROM EXA_DBA_OBJ_PRIVS WHERE GRANTEE = 'ACC_MNE_USER' AND OBJECT_NAME = 'ACC_MNE_SCHEMA' AND PRIVILEGE = 'SELECT')`).Scan(&n)
		if err != nil {
			return err
		}
		if n != 5 {
			return fmt.Errorf("ACC_MNE_USER holds %d of its 5 grants", n)
		}
		return nil
	}
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckUserDestroy,
		Steps: []resource.TestStep{
			{Config: good, Check: held},
			// Every grant moves to an endpoint that does not exist
			{
				Config:      config("ACC_MNE_NOBODY", "ACC_MNE_NOROLE", "ACC_MNE_NOCONN", "ACC_MNE_NOTARGET", "ACC_MNE_NOSCHEMA"),
				ExpectError: regexp.MustCompile(`does not exist`),
			},
			// Nothing was revoked: back to the original config, all grants held
			{
				PreConfig: func() {
					if err := held(nil); err != nil {
						t.Fatalf("after refused update: %v", err)
					}
				},
				Config: good,
				Check:  held,
			},
		},
	})
}

func TestAccObjectPrivilege_OnSchema(t *testing.T) {
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckObjectPrivilegeDestroy,
		Steps: []resource.TestStep{
			{
				Config: providerConfig() + `
resource "exasol_schema" "test" {
  name = "ACC_OBJPRIV_SCHEMA"
}

resource "exasol_role" "test" {
  name = "ACC_OBJPRIV_ROLE"
}

resource "exasol_object_privilege" "test" {
  grantee     = exasol_role.test.name
  privileges  = ["SELECT"]
  object_type = "SCHEMA"
  object_name = exasol_schema.test.name
}`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("exasol_object_privilege.test", "object_type", "SCHEMA"),
					resource.TestCheckResourceAttr("exasol_object_privilege.test", "privileges.#", "1"),
				),
			},
			// Add a privilege
			{
				Config: providerConfig() + `
resource "exasol_schema" "test" {
  name = "ACC_OBJPRIV_SCHEMA"
}
resource "exasol_role" "test" {
  name = "ACC_OBJPRIV_ROLE"
}
resource "exasol_object_privilege" "test" {
  grantee     = exasol_role.test.name
  privileges  = ["SELECT", "INSERT"]
  object_type = "SCHEMA"
  object_name = exasol_schema.test.name
}`,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("exasol_object_privilege.test", plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("exasol_object_privilege.test", "privileges.#", "2"),
				),
			},
		},
	})
}

func TestAccImpersonationGrant(t *testing.T) {
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckImpersonationGrantDestroy,
		Steps: []resource.TestStep{
			{
				Config: providerConfig() + `
resource "exasol_user" "allowed" {
  name      = "ACC_IMPERSONATION_ALLOWED"
  auth_type = "PASSWORD"
  password  = "allowed-password"
}
resource "exasol_user" "denied" {
  name      = "ACC_IMPERSONATION_DENIED"
  auth_type = "PASSWORD"
  password  = "denied-password"
}
resource "exasol_role" "grantee" {
  name = "ACC_IMPERSONATION_GRANTEE"
}
resource "exasol_role" "target" {
  name = "ACC_IMPERSONATION_TARGET_ROLE"
}
resource "exasol_role_grant" "target_to_denied" {
  role    = exasol_role.target.name
  grantee = exasol_user.denied.name
}
resource "exasol_user" "login" {
  name      = "ACC_IMPERSONATION_LOGIN"
  auth_type = "PASSWORD"
  password  = "login-password"
}
resource "exasol_system_privilege" "login_session" {
  grantee   = exasol_user.login.name
  privilege = "CREATE SESSION"
}
resource "exasol_role_grant" "grantee_to_login" {
  role    = exasol_role.grantee.name
  grantee = exasol_user.login.name
}
resource "exasol_user_impersonation_grant" "allowed" {
  grantee           = exasol_role.grantee.name
  target            = exasol_user.allowed.name
}
resource "exasol_role_impersonation_grant" "target" {
  grantee = exasol_role.grantee.name
  target  = exasol_role.target.name
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckFunc(testAccCheckImpersonationEnforcement),
					resource.TestCheckFunc(testAccCheckRoleImpersonationEnforcement),
					resource.TestCheckResourceAttr("exasol_user_impersonation_grant.allowed", "grantee", "ACC_IMPERSONATION_GRANTEE"),
					resource.TestCheckResourceAttr("exasol_user_impersonation_grant.allowed", "target", "ACC_IMPERSONATION_ALLOWED"),
					resource.TestCheckResourceAttr("exasol_user_impersonation_grant.allowed", "id", "ACC_IMPERSONATION_GRANTEE|ACC_IMPERSONATION_ALLOWED"),
					resource.TestCheckResourceAttr("exasol_role_impersonation_grant.target", "target", "ACC_IMPERSONATION_TARGET_ROLE"),
					resource.TestCheckResourceAttr("exasol_role_impersonation_grant.target", "id", "ACC_IMPERSONATION_GRANTEE|ACC_IMPERSONATION_TARGET_ROLE"),
				),
			},
			{
				Config: providerConfig() + `
resource "exasol_user" "allowed" {
  name      = "ACC_IMPERSONATION_ALLOWED"
  auth_type = "PASSWORD"
  password  = "allowed-password"
}
resource "exasol_user" "denied" {
  name      = "ACC_IMPERSONATION_DENIED"
  auth_type = "PASSWORD"
  password  = "denied-password"
}
resource "exasol_role" "grantee" {
  name = "ACC_IMPERSONATION_GRANTEE"
}
resource "exasol_role" "target" {
  name = "ACC_IMPERSONATION_TARGET_ROLE"
}
resource "exasol_role_grant" "target_to_denied" {
  role    = exasol_role.target.name
  grantee = exasol_user.denied.name
}
resource "exasol_user" "login" {
  name      = "ACC_IMPERSONATION_LOGIN"
  auth_type = "PASSWORD"
  password  = "login-password"
}
resource "exasol_system_privilege" "login_session" {
  grantee   = exasol_user.login.name
  privilege = "CREATE SESSION"
}
resource "exasol_role_grant" "grantee_to_login" {
  role    = exasol_role.grantee.name
  grantee = exasol_user.login.name
}
resource "exasol_user_impersonation_grant" "allowed" {
  grantee           = exasol_role.grantee.name
  target            = exasol_user.denied.name
}
resource "exasol_role_impersonation_grant" "target" {
  grantee = exasol_role.grantee.name
  target  = exasol_role.target.name
}
`,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("exasol_user_impersonation_grant.allowed", plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.TestCheckFunc(testAccCheckImpersonationEnforcementAfterUpdate),
			},
			{
				ResourceName:      "exasol_user_impersonation_grant.allowed",
				ImportState:       true,
				ImportStateVerify: true,
				ImportStateId:     "ACC_IMPERSONATION_GRANTEE|ACC_IMPERSONATION_DENIED",
			},
			{
				ResourceName:      "exasol_role_impersonation_grant.target",
				ImportState:       true,
				ImportStateVerify: true,
				ImportStateId:     "ACC_IMPERSONATION_GRANTEE|ACC_IMPERSONATION_TARGET_ROLE",
			},
		},
	})
}

// --- Connection Grant ---

func TestAccConnectionGrant(t *testing.T) {
	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckConnectionGrantDestroy,
		Steps: []resource.TestStep{
			{
				Config: providerConfig() + `
resource "exasol_connection" "test" {
  name = "ACC_CONNGRANT_CONN"
  to   = "localhost:8563"
}
resource "exasol_role" "test" {
  name = "ACC_CONNGRANT_ROLE"
}
resource "exasol_connection_grant" "test" {
  connection_name = exasol_connection.test.name
  grantee         = exasol_role.test.name
}`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("exasol_connection_grant.test", "id"),
					resource.TestCheckResourceAttr("exasol_connection_grant.test", "connection_name", "ACC_CONNGRANT_CONN"),
					resource.TestCheckResourceAttr("exasol_connection_grant.test", "grantee", "ACC_CONNGRANT_ROLE"),
				),
			},
			// Import
			{
				ResourceName:      "exasol_connection_grant.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// Exasol stores ALL as one row per privilege, and the rows depend on the object
// type and the grantee (REFERENCES goes to users, never to roles). A partial
// REVOKE outside Terraform must show as drift, and apply must restore every row.
func TestAccObjectPrivilege_AllPartialRevoke(t *testing.T) {
	db := testAccDB(t)
	const user = "ACC_ALLDRIFT_U"
	grant := func(name, grantee, objectType, object string, privileges string) string {
		return fmt.Sprintf(`
resource "exasol_object_privilege" "%s" {
  grantee     = %s
  privileges  = %s
  object_type = "%s"
  object_name = "%s"
}`, name, grantee, privileges, objectType, object)
	}
	config := func(srPrivileges string) string {
		return providerConfig() + `
resource "exasol_role" "r" {
  name = "ACC_ALLDRIFT_R"
}` +
			grant("sr", "exasol_role.r.name", "SCHEMA", "ACC_ALLDRIFT_S", srPrivileges) +
			grant("su", `"`+user+`"`, "SCHEMA", "ACC_ALLDRIFT_S", `["ALL"]`) +
			grant("tr", "exasol_role.r.name", "TABLE", "ACC_ALLDRIFT_S.T", `["ALL"]`) +
			grant("tu", `"`+user+`"`, "TABLE", "ACC_ALLDRIFT_S.T", `["ALL"]`) +
			grant("vr", "exasol_role.r.name", "VIEW", "ACC_ALLDRIFT_S.V", `["ALL"]`)
	}
	// rows lists the privileges per grantee and object, e.g. "ACC_ALLDRIFT_R T" -> "ALTER,DELETE,...".
	rows := func() (map[string]string, error) {
		res, err := db.Query(`SELECT GRANTEE || ' ' || OBJECT_NAME, GROUP_CONCAT(PRIVILEGE ORDER BY PRIVILEGE)
FROM EXA_DBA_OBJ_PRIVS WHERE GRANTEE IN ('ACC_ALLDRIFT_R', '` + user + `') GROUP BY GRANTEE, OBJECT_NAME`)
		if err != nil {
			return nil, err
		}
		defer res.Close()
		m := map[string]string{}
		for res.Next() {
			var k, v string
			if err := res.Scan(&k, &v); err != nil {
				return nil, err
			}
			m[k] = v
		}
		return m, res.Err()
	}
	var full map[string]string
	sameAsFull := func(_ *terraform.State) error {
		got, err := rows()
		if err != nil {
			return err
		}
		if fmt.Sprint(got) != fmt.Sprint(full) {
			return fmt.Errorf("privileges after apply:\n%v\nwant:\n%v", got, full)
		}
		return nil
	}
	revoke := func(stmts ...string) func() {
		return func() {
			for _, stmt := range stmts {
				if _, err := db.Exec(stmt); err != nil {
					t.Fatalf("%s: %v", stmt, err)
				}
			}
		}
	}
	resource.ParallelTest(t, resource.TestCase{
		PreCheck: func() {
			testAccPreCheck(t)
			t.Cleanup(func() {
				_, _ = db.Exec(`DROP SCHEMA IF EXISTS ACC_ALLDRIFT_S CASCADE`)
				_, _ = db.Exec(`DROP USER IF EXISTS ` + user + ` CASCADE`)
				db.Close()
			})
			for _, stmt := range []string{
				`DROP USER IF EXISTS ` + user + ` CASCADE`,
				`CREATE SCHEMA IF NOT EXISTS ACC_ALLDRIFT_S`,
				`CREATE OR REPLACE TABLE ACC_ALLDRIFT_S.T (A INT)`,
				`CREATE OR REPLACE VIEW ACC_ALLDRIFT_S.V AS SELECT A FROM ACC_ALLDRIFT_S.T`,
				`CREATE USER ` + user + ` IDENTIFIED BY "Acc_Alldrift_1"`,
			} {
				if _, err := db.Exec(stmt); err != nil {
					t.Fatalf("setup %q: %v", stmt, err)
				}
			}
		},
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckObjectPrivilegeDestroy,
		Steps: []resource.TestStep{
			// ALL on schema, table and view, to a role and a user: no drift.
			{
				Config: config(`["ALL"]`),
				Check: func(_ *terraform.State) error {
					var err error
					if full, err = rows(); err != nil {
						return err
					}
					if !strings.Contains(full[user+" T"], "REFERENCES") || strings.Contains(full["ACC_ALLDRIFT_R T"], "REFERENCES") {
						return fmt.Errorf("ALL on a table: want REFERENCES for the user only, got %v", full)
					}
					return nil
				},
			},
			// Partial revokes: one row from each of three grants. Only those
			// three plan an update, and apply restores every row.
			{
				PreConfig: revoke(
					`REVOKE SELECT ON SCHEMA ACC_ALLDRIFT_S FROM ACC_ALLDRIFT_R`,
					`REVOKE INSERT ON ACC_ALLDRIFT_S.T FROM ACC_ALLDRIFT_R`,
					`REVOKE REFERENCES ON ACC_ALLDRIFT_S.T FROM `+user,
				),
				Config: config(`["ALL"]`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("exasol_object_privilege.sr", plancheck.ResourceActionUpdate),
						plancheck.ExpectResourceAction("exasol_object_privilege.tr", plancheck.ResourceActionUpdate),
						plancheck.ExpectResourceAction("exasol_object_privilege.tu", plancheck.ResourceActionUpdate),
						plancheck.ExpectResourceAction("exasol_object_privilege.su", plancheck.ResourceActionNoop),
						plancheck.ExpectResourceAction("exasol_object_privilege.vr", plancheck.ResourceActionNoop),
					},
				},
				Check: sameAsFull,
			},
			// ALL on a view is one row (SELECT): revoking it removes the grant.
			{
				PreConfig: revoke(`REVOKE SELECT ON ACC_ALLDRIFT_S.V FROM ACC_ALLDRIFT_R`),
				Config:    config(`["ALL"]`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("exasol_object_privilege.vr", plancheck.ResourceActionCreate),
					},
				},
				Check: sameAsFull,
			},
			// After a partial revoke, narrowing ALL to explicit privileges
			// keeps exactly those and revokes the rest.
			{
				PreConfig: revoke(`REVOKE USAGE ON SCHEMA ACC_ALLDRIFT_S FROM ACC_ALLDRIFT_R`),
				Config:    config(`["SELECT", "USAGE"]`),
				Check: func(_ *terraform.State) error {
					got, err := rows()
					if err != nil {
						return err
					}
					if got["ACC_ALLDRIFT_R ACC_ALLDRIFT_S"] != "SELECT,USAGE" {
						return fmt.Errorf("schema privileges of role: got %q, want SELECT,USAGE", got["ACC_ALLDRIFT_R ACC_ALLDRIFT_S"])
					}
					return nil
				},
			},
			// And back to ALL: every row again.
			{
				Config: config(`["ALL"]`),
				Check:  sameAsFull,
			},
		},
	})
}

// State written by v0.3.3 has no recorded ALL rows. The first refresh must not
// plan a change, must record the rows that exist, and later partial revokes
// must show as drift. Not parallel: it sets the provider namespace so the
// registry release and this build share one provider address.
func TestAccObjectPrivilege_AllUpgradeFromUnrecordedState(t *testing.T) {
	t.Setenv("TF_ACC_PROVIDER_NAMESPACE", "exasol-labs")
	db := testAccDB(t)
	t.Cleanup(func() { db.Close() })
	config := providerConfig() + `
terraform {
  required_providers {
    exasol = {
      source = "exasol-labs/exasol"
    }
  }
}
resource "exasol_schema" "s" {
  name = "ACC_ALLUPG_S"
}
resource "exasol_role" "r" {
  name = "ACC_ALLUPG_R"
}
resource "exasol_object_privilege" "all" {
  grantee     = exasol_role.r.name
  privileges  = ["ALL"]
  object_type = "SCHEMA"
  object_name = exasol_schema.s.name
}`
	count := func() (int, error) {
		var n int
		err := db.QueryRow(`SELECT COUNT(*) FROM EXA_DBA_OBJ_PRIVS WHERE GRANTEE = 'ACC_ALLUPG_R'`).Scan(&n)
		return n, err
	}
	var full int
	resource.Test(t, resource.TestCase{
		PreCheck:     func() { testAccPreCheck(t) },
		CheckDestroy: testAccCheckObjectPrivilegeDestroy,
		Steps: []resource.TestStep{
			{
				ExternalProviders: map[string]resource.ExternalProvider{
					"exasol": {Source: "exasol-labs/exasol", VersionConstraint: "0.3.3"},
				},
				Config: config,
				Check: func(_ *terraform.State) error {
					var err error
					full, err = count()
					return err
				},
			},
			{
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Config:                   config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				PreConfig: func() {
					if _, err := db.Exec(`REVOKE SELECT ON SCHEMA ACC_ALLUPG_S FROM ACC_ALLUPG_R`); err != nil {
						t.Fatalf("revoke outside Terraform: %v", err)
					}
				},
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("exasol_object_privilege.all", plancheck.ResourceActionUpdate),
					},
				},
				Check: func(_ *terraform.State) error {
					n, err := count()
					if err != nil {
						return err
					}
					if n != full {
						return fmt.Errorf("rows after apply: %d, want %d", n, full)
					}
					return nil
				},
			},
		},
	})
}

// Edge cases of ALL and of the privileges list: state saved after a partial
// revoke (apply -refresh-only), then narrowing or destroy; removing ALL from a
// list that keeps a privilege; repeated entries and lower case; adding to a
// list with ALL after a partial revoke.
func TestAccObjectPrivilege_AllEdgeCases(t *testing.T) {
	db := testAccDB(t)
	config := func(privileges string) string {
		c := providerConfig() + `
resource "exasol_role" "r" {
  name = "ACC_ALLEDGE_R"
}`
		if privileges == "" {
			return c
		}
		return c + `
resource "exasol_object_privilege" "p" {
  grantee     = exasol_role.r.name
  privileges  = ` + privileges + `
  object_type = "SCHEMA"
  object_name = "ACC_ALLEDGE_S"
}`
	}
	rows := func() (string, error) {
		var v sql.NullString
		err := db.QueryRow(`SELECT GROUP_CONCAT(PRIVILEGE ORDER BY PRIVILEGE) FROM EXA_DBA_OBJ_PRIVS WHERE GRANTEE = 'ACC_ALLEDGE_R'`).Scan(&v)
		return v.String, err
	}
	var full string
	expect := func(want *string) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			got, err := rows()
			if err != nil {
				return err
			}
			if got != *want {
				return fmt.Errorf("privileges of ACC_ALLEDGE_R: got %q, want %q", got, *want)
			}
			return nil
		}
	}
	str := func(s string) *string { return &s }
	exec := func(stmts ...string) func() {
		return func() {
			for _, stmt := range stmts {
				if _, err := db.Exec(stmt); err != nil {
					t.Fatalf("%s: %v", stmt, err)
				}
			}
		}
	}
	const revokeInsert = `REVOKE INSERT ON SCHEMA ACC_ALLEDGE_S FROM ACC_ALLEDGE_R`
	const grantInsert = `GRANT INSERT ON SCHEMA ACC_ALLEDGE_S TO ACC_ALLEDGE_R`
	resource.ParallelTest(t, resource.TestCase{
		PreCheck: func() {
			testAccPreCheck(t)
			t.Cleanup(func() {
				_, _ = db.Exec(`DROP SCHEMA IF EXISTS ACC_ALLEDGE_S CASCADE`)
				db.Close()
			})
			exec(`CREATE SCHEMA IF NOT EXISTS ACC_ALLEDGE_S`)()
		},
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckObjectPrivilegeDestroy,
		Steps: []resource.TestStep{
			{
				Config: config(`["ALL"]`),
				Check: func(_ *terraform.State) error {
					var err error
					full, err = rows()
					return err
				},
			},
			// State saved with the rows left after a partial revoke, then
			// INSERT granted again outside Terraform. Narrowing to SELECT
			// must revoke every other row, INSERT included.
			{PreConfig: exec(revokeInsert), RefreshState: true, ExpectNonEmptyPlan: true},
			{PreConfig: exec(grantInsert), Config: config(`["SELECT"]`), Check: expect(str("SELECT"))},
			{Config: config(`["ALL"]`), Check: expect(&full)},
			// The same, then the grant is removed: nothing may stay.
			{PreConfig: exec(revokeInsert), RefreshState: true, ExpectNonEmptyPlan: true},
			{PreConfig: exec(grantInsert), Config: config(""), Check: expect(str(""))},
			// Removing ALL keeps the privileges the new list names.
			{Config: config(`["ALL", "SELECT"]`), Check: expect(&full)},
			{Config: config(`["SELECT"]`), Check: expect(str("SELECT"))},
			{Config: config(`["ALL", "SELECT"]`), Check: expect(&full)},
			{Config: config(`["SELECT", "INSERT"]`), Check: expect(str("INSERT,SELECT"))},
			// Lower case and repeated entries: no change on the next plan
			// (the test framework fails a step whose follow-up plan is not empty).
			{Config: config(`["all"]`), Check: expect(&full)},
			{Config: config(`["Select", "SELECT", "insert"]`), Check: expect(str("INSERT,SELECT"))},
			{Config: config(`["ALL", "ALL"]`), Check: expect(&full)},
			// A partial revoke, then a change that keeps ALL: every row again.
			{
				PreConfig: exec(revokeInsert),
				Config:    config(`["ALL", "SELECT"]`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("exasol_object_privilege.p", plancheck.ResourceActionUpdate),
					},
				},
				Check: expect(&full),
			},
		},
	})
}
