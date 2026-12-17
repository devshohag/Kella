using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Kella.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class AddMonitors : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "monitor_checks",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    OrganizationId = table.Column<Guid>(type: "uuid", nullable: false),
                    MonitorId = table.Column<Guid>(type: "uuid", nullable: false),
                    Ts = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    Ok = table.Column<bool>(type: "boolean", nullable: false),
                    LatencyMs = table.Column<int>(type: "integer", nullable: true),
                    StatusCode = table.Column<int>(type: "integer", nullable: true),
                    Error = table.Column<string>(type: "text", nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_monitor_checks", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "monitors",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    OrganizationId = table.Column<Guid>(type: "uuid", nullable: false),
                    Name = table.Column<string>(type: "text", nullable: false),
                    Kind = table.Column<int>(type: "integer", nullable: false),
                    Target = table.Column<string>(type: "text", nullable: false),
                    Port = table.Column<int>(type: "integer", nullable: true),
                    IntervalSec = table.Column<int>(type: "integer", nullable: false),
                    GraceSec = table.Column<int>(type: "integer", nullable: false),
                    Enabled = table.Column<bool>(type: "boolean", nullable: false),
                    ShowOnStatusPage = table.Column<bool>(type: "boolean", nullable: false),
                    Status = table.Column<int>(type: "integer", nullable: false),
                    ConsecutiveFailures = table.Column<int>(type: "integer", nullable: false),
                    LastCheckedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    LastSuccessAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    LastFailureAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    LastPingAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    LastLatencyMs = table.Column<int>(type: "integer", nullable: true),
                    LastStatusCode = table.Column<int>(type: "integer", nullable: true),
                    LastError = table.Column<string>(type: "text", nullable: true),
                    PingTokenHash = table.Column<string>(type: "text", nullable: true),
                    IncidentId = table.Column<Guid>(type: "uuid", nullable: true),
                    SslExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    DomainExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    ExpiryCheckedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    SslAlertsSent = table.Column<string>(type: "text", nullable: false),
                    DomainAlertsSent = table.Column<string>(type: "text", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_monitors", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "status_pages",
                columns: table => new
                {
                    OrganizationId = table.Column<Guid>(type: "uuid", nullable: false),
                    Slug = table.Column<string>(type: "text", nullable: false),
                    Title = table.Column<string>(type: "text", nullable: false),
                    Enabled = table.Column<bool>(type: "boolean", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_status_pages", x => x.OrganizationId);
                });

            migrationBuilder.CreateIndex(
                name: "IX_monitor_checks_OrganizationId_MonitorId_Ts",
                table: "monitor_checks",
                columns: new[] { "OrganizationId", "MonitorId", "Ts" });

            migrationBuilder.CreateIndex(
                name: "IX_monitors_OrganizationId_Enabled",
                table: "monitors",
                columns: new[] { "OrganizationId", "Enabled" });

            migrationBuilder.CreateIndex(
                name: "IX_monitors_PingTokenHash",
                table: "monitors",
                column: "PingTokenHash",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_status_pages_Slug",
                table: "status_pages",
                column: "Slug",
                unique: true);
            migrationBuilder.Sql("""
                ALTER TABLE monitors ENABLE ROW LEVEL SECURITY;
                ALTER TABLE monitor_checks ENABLE ROW LEVEL SECURITY;
                ALTER TABLE status_pages ENABLE ROW LEVEL SECURITY;
                CREATE POLICY organization_scope ON monitors
                    USING ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid)
                    WITH CHECK ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid);
                CREATE POLICY organization_scope ON monitor_checks
                    USING ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid)
                    WITH CHECK ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid);
                CREATE POLICY organization_scope ON status_pages
                    USING ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid)
                    WITH CHECK ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid);
                CREATE FUNCTION public.kella_heartbeat_org(credential text) RETURNS uuid
                LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog
                AS $$ SELECT (array_agg("OrganizationId"))[1] FROM public.monitors
                      WHERE "PingTokenHash" = credential HAVING count(*) = 1 $$;
                CREATE FUNCTION public.kella_status_org(slug text) RETURNS uuid
                LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog
                AS $$ SELECT "OrganizationId" FROM public.status_pages WHERE "Slug" = slug AND "Enabled" $$;
                REVOKE ALL ON FUNCTION public.kella_heartbeat_org(text), public.kella_status_org(text) FROM PUBLIC;
                """);

        }
        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("DROP FUNCTION public.kella_heartbeat_org(text), public.kella_status_org(text);");
            migrationBuilder.DropTable(
                name: "monitor_checks");

            migrationBuilder.DropTable(
                name: "monitors");

            migrationBuilder.DropTable(
                name: "status_pages");
        }
    }
}
