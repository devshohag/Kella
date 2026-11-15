using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Kella.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class AddGraphRollups : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "graph_rollups",
                schema: "graph",
                columns: table => new
                {
                    OrganizationId = table.Column<Guid>(type: "uuid", nullable: false),
                    Kind = table.Column<string>(type: "text", nullable: false),
                    Json = table.Column<string>(type: "text", nullable: false),
                    ComputedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    DurationMs = table.Column<int>(type: "integer", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_graph_rollups", x => new { x.OrganizationId, x.Kind });
                });
            migrationBuilder.Sql("""
                ALTER TABLE graph.graph_rollups ENABLE ROW LEVEL SECURITY;
                CREATE POLICY organization_scope ON graph.graph_rollups
                    USING ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid)
                    WITH CHECK ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid);
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "graph_rollups",
                schema: "graph");
        }
    }
}
