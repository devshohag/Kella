using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Kella.Infrastructure.Migrations;

[DbContext(typeof(KellaDbContext))]
[Migration("20261113030000_ScopeOrganizationUpdates")]
public sealed class ScopeOrganizationUpdates : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
        CREATE POLICY organization_discovery ON organizations FOR SELECT USING (true);
        CREATE POLICY organization_settings_update ON organizations FOR UPDATE
            USING ("Id" = NULLIF(current_setting('kella.organization_id', true), '')::uuid)
            WITH CHECK ("Id" = NULLIF(current_setting('kella.organization_id', true), '')::uuid);
        """);

    protected override void Down(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        DROP POLICY organization_settings_update ON organizations;
        DROP POLICY organization_discovery ON organizations;
        ALTER TABLE organizations DISABLE ROW LEVEL SECURITY;
        """);
}
