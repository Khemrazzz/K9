using System;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;

#nullable disable

namespace K9.Api.Data.Migrations
{
    /// <inheritdoc />
    public partial class AssessmentImport : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "assessment_imports",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    organization_id = table.Column<Guid>(type: "uuid", nullable: false),
                    file_sha256 = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    file_bytes = table.Column<long>(type: "bigint", nullable: false),
                    imported_by = table.Column<Guid>(type: "uuid", nullable: true),
                    imported_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false, defaultValueSql: "clock_timestamp()"),
                    observations_received = table.Column<int>(type: "integer", nullable: false),
                    observations_recorded = table.Column<int>(type: "integer", nullable: false),
                    observations_already_known = table.Column<int>(type: "integer", nullable: false),
                    observations_collapsed = table.Column<int>(type: "integer", nullable: false),
                    findings_opened = table.Column<int>(type: "integer", nullable: false),
                    findings_reopened = table.Column<int>(type: "integer", nullable: false),
                    findings_fixed = table.Column<int>(type: "integer", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_assessment_imports", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "finding_observations",
                columns: table => new
                {
                    id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityAlwaysColumn),
                    organization_id = table.Column<Guid>(type: "uuid", nullable: false),
                    import_id = table.Column<Guid>(type: "uuid", nullable: false),
                    identity_hash = table.Column<byte[]>(type: "bytea", nullable: false),
                    provider = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    account_uid = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    check_id = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    location = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    resource_uid = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: false),
                    resource_name = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: false),
                    scan_time = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    result = table.Column<string>(type: "character varying(8)", maxLength: 8, nullable: false),
                    muted = table.Column<bool>(type: "boolean", nullable: false),
                    severity_id = table.Column<int>(type: "integer", nullable: false),
                    status_detail = table.Column<string>(type: "character varying(4000)", maxLength: 4000, nullable: false),
                    resource_type = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    title = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: false),
                    severity = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    remediation = table.Column<string>(type: "text", nullable: true),
                    prowler_finding_uid = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: false),
                    prowler_scan_id = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    prowler_version = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    ocsf_version = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    canonical_content = table.Column<string>(type: "text", nullable: false),
                    fingerprint_version = table.Column<int>(type: "integer", nullable: false),
                    fingerprint = table.Column<byte[]>(type: "bytea", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false, defaultValueSql: "clock_timestamp()")
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_finding_observations", x => x.id);
                    table.CheckConstraint("ck_finding_observations_result", "result IN ('PASS', 'FAIL', 'MANUAL', 'MUTED')");
                });

            migrationBuilder.CreateTable(
                name: "findings",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    organization_id = table.Column<Guid>(type: "uuid", nullable: false),
                    identity_hash = table.Column<byte[]>(type: "bytea", nullable: false),
                    provider = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    account_uid = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    check_id = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    location = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    resource_uid = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: false),
                    resource_name = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: false),
                    title = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: false),
                    severity = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    status = table.Column<string>(type: "character varying(10)", maxLength: 10, nullable: false),
                    verification = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    reopened = table.Column<bool>(type: "boolean", nullable: false),
                    needs_review = table.Column<bool>(type: "boolean", nullable: false),
                    muted_in_source = table.Column<bool>(type: "boolean", nullable: false),
                    reassessed = table.Column<bool>(type: "boolean", nullable: false),
                    open_since = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    fixed_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    decisive_observation_id = table.Column<long>(type: "bigint", nullable: false),
                    latest_observation_id = table.Column<long>(type: "bigint", nullable: false),
                    decided_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    last_observed_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false, defaultValueSql: "clock_timestamp()"),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false, defaultValueSql: "clock_timestamp()")
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_findings", x => x.id);
                    table.CheckConstraint("ck_findings_status", "status IN ('Open', 'Fixed')");
                });

            migrationBuilder.CreateIndex(
                name: "ix_assessment_imports_organization_id_file_sha256",
                table: "assessment_imports",
                columns: new[] { "organization_id", "file_sha256" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_assessment_imports_organization_id_imported_at",
                table: "assessment_imports",
                columns: new[] { "organization_id", "imported_at" });

            migrationBuilder.CreateIndex(
                name: "ix_finding_observations_organization_id_identity_hash_scan_time",
                table: "finding_observations",
                columns: new[] { "organization_id", "identity_hash", "scan_time" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_finding_observations_organization_id_import_id",
                table: "finding_observations",
                columns: new[] { "organization_id", "import_id" });

            migrationBuilder.CreateIndex(
                name: "ix_finding_observations_organization_id_provider_account_uid_s",
                table: "finding_observations",
                columns: new[] { "organization_id", "provider", "account_uid", "scan_time" });

            migrationBuilder.CreateIndex(
                name: "ix_findings_organization_id_identity_hash",
                table: "findings",
                columns: new[] { "organization_id", "identity_hash" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_findings_organization_id_status",
                table: "findings",
                columns: new[] { "organization_id", "status" });

            migrationBuilder.Sql("""
                -- Import history is append-only for everyone below the table owner, and the
                -- runtime role cannot even edit the rows of scans it just imported.
                REVOKE UPDATE, DELETE, TRUNCATE ON assessment_imports FROM k9_app;
                REVOKE UPDATE, DELETE, TRUNCATE ON finding_observations FROM k9_app;
                -- Findings are a projection the importer maintains, but it never deletes them.
                REVOKE DELETE, TRUNCATE ON findings FROM k9_app;

                ALTER TABLE assessment_imports ENABLE ROW LEVEL SECURITY;
                ALTER TABLE finding_observations ENABLE ROW LEVEL SECURITY;
                ALTER TABLE findings ENABLE ROW LEVEL SECURITY;

                CREATE POLICY assessment_imports_select ON assessment_imports FOR SELECT
                    USING (organization_id = k9_current_organization_id());
                CREATE POLICY assessment_imports_insert ON assessment_imports FOR INSERT
                    WITH CHECK (organization_id = k9_current_organization_id());

                CREATE POLICY finding_observations_select ON finding_observations FOR SELECT
                    USING (organization_id = k9_current_organization_id());
                CREATE POLICY finding_observations_insert ON finding_observations FOR INSERT
                    WITH CHECK (organization_id = k9_current_organization_id());

                CREATE POLICY findings_select ON findings FOR SELECT
                    USING (organization_id = k9_current_organization_id());
                CREATE POLICY findings_insert ON findings FOR INSERT
                    WITH CHECK (organization_id = k9_current_organization_id());
                CREATE POLICY findings_update ON findings FOR UPDATE
                    USING (organization_id = k9_current_organization_id())
                    WITH CHECK (organization_id = k9_current_organization_id());

                -- Also stops the owner from rewriting history by accident. Retention has to
                -- be a deliberate migration that drops these triggers.
                CREATE FUNCTION public.k9_assessment_history_append_only() RETURNS trigger
                    LANGUAGE plpgsql
                    SET search_path = ''
                    AS $$
                BEGIN
                    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
                END
                $$;

                CREATE TRIGGER assessment_imports_no_update_or_delete
                    BEFORE UPDATE OR DELETE ON public.assessment_imports
                    FOR EACH ROW EXECUTE FUNCTION public.k9_assessment_history_append_only();
                CREATE TRIGGER assessment_imports_no_truncate
                    BEFORE TRUNCATE ON public.assessment_imports
                    FOR EACH STATEMENT EXECUTE FUNCTION public.k9_assessment_history_append_only();

                CREATE TRIGGER finding_observations_no_update_or_delete
                    BEFORE UPDATE OR DELETE ON public.finding_observations
                    FOR EACH ROW EXECUTE FUNCTION public.k9_assessment_history_append_only();
                CREATE TRIGGER finding_observations_no_truncate
                    BEFORE TRUNCATE ON public.finding_observations
                    FOR EACH STATEMENT EXECUTE FUNCTION public.k9_assessment_history_append_only();

                -- One transaction-scoped lock per (organization, provider, account), so
                -- imports of the same account serialize without taking a lock per identity.
                -- A hash collision only makes two imports wait; it never grants access.
                -- Parameters are deliberately unnamed: operators may replace this function
                -- with CREATE OR REPLACE, which cannot rename existing parameters.
                CREATE FUNCTION public.k9_assessment_lock_key(uuid, text, text)
                    RETURNS bigint
                    LANGUAGE sql IMMUTABLE
                    SET search_path = pg_catalog, pg_temp
                    AS $$
                    SELECT ('x' || substr(md5($1::text || chr(31) || $2 || chr(31) || $3), 1, 16))::bit(64)::bigint
                $$;

                REVOKE ALL ON FUNCTION public.k9_assessment_lock_key(uuid, text, text) FROM PUBLIC;
                GRANT EXECUTE ON FUNCTION public.k9_assessment_lock_key(uuid, text, text) TO k9_app;
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("""
                DROP FUNCTION public.k9_assessment_lock_key(uuid, text, text);

                DROP TRIGGER IF EXISTS finding_observations_no_truncate ON public.finding_observations;
                DROP TRIGGER IF EXISTS finding_observations_no_update_or_delete ON public.finding_observations;
                DROP TRIGGER IF EXISTS assessment_imports_no_truncate ON public.assessment_imports;
                DROP TRIGGER IF EXISTS assessment_imports_no_update_or_delete ON public.assessment_imports;
                DROP FUNCTION public.k9_assessment_history_append_only();

                DROP POLICY IF EXISTS findings_update ON findings;
                DROP POLICY IF EXISTS findings_insert ON findings;
                DROP POLICY IF EXISTS findings_select ON findings;
                DROP POLICY IF EXISTS finding_observations_insert ON finding_observations;
                DROP POLICY IF EXISTS finding_observations_select ON finding_observations;
                DROP POLICY IF EXISTS assessment_imports_insert ON assessment_imports;
                DROP POLICY IF EXISTS assessment_imports_select ON assessment_imports;

                ALTER TABLE findings DISABLE ROW LEVEL SECURITY;
                ALTER TABLE finding_observations DISABLE ROW LEVEL SECURITY;
                ALTER TABLE assessment_imports DISABLE ROW LEVEL SECURITY;
                """);

            migrationBuilder.DropTable(
                name: "assessment_imports");

            migrationBuilder.DropTable(
                name: "finding_observations");

            migrationBuilder.DropTable(
                name: "findings");
        }
    }
}
