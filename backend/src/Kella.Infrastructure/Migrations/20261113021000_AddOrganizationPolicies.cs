using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Kella.Infrastructure.Migrations;

[DbContext(typeof(KellaDbContext))]
[Migration("20261113021000_AddOrganizationPolicies")]
public sealed class AddOrganizationPolicies : Migration
{
    private static readonly string[] Tables = ["auth_sessions", "assets", "workspaces", "tenants",
        "events", "events_default", "audit_log", "findings", "incidents", "actions", "baselines",
        "ip_reputation", "alert_routes", "alert_deliveries"];

    protected override void Up(MigrationBuilder migrationBuilder)
    {
        foreach (var table in Tables)
        {
            migrationBuilder.Sql($"""
                ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;
                CREATE POLICY organization_scope ON {table}
                    USING ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid)
                    WITH CHECK ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid);
                """);
        }
        migrationBuilder.Sql("""
            ALTER TABLE agent_commands ENABLE ROW LEVEL SECURITY;
            CREATE POLICY organization_scope ON agent_commands USING (
                EXISTS (SELECT FROM public.servers s
                    WHERE s."Id" = agent_commands."ServerId"
                      AND s."OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid)
            );
            """);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.Sql("""
            DROP POLICY organization_scope ON agent_commands;
            ALTER TABLE agent_commands DISABLE ROW LEVEL SECURITY;
            """);
        foreach (var table in Tables)
        {
            migrationBuilder.Sql($"""
                DROP POLICY organization_scope ON {table};
                ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;
                """);
        }
    }
}
