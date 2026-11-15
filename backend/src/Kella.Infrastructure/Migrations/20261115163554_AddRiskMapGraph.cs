using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Kella.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class AddRiskMapGraph : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.EnsureSchema(
                name: "graph");

            migrationBuilder.CreateTable(
                name: "graph_edges",
                schema: "graph",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    OrganizationId = table.Column<Guid>(type: "uuid", nullable: false),
                    Type = table.Column<string>(type: "text", nullable: false),
                    FromId = table.Column<Guid>(type: "uuid", nullable: false),
                    ToId = table.Column<Guid>(type: "uuid", nullable: false),
                    Origin = table.Column<string>(type: "text", nullable: false),
                    TenantId = table.Column<Guid>(type: "uuid", nullable: true),
                    WorkspaceId = table.Column<Guid>(type: "uuid", nullable: true),
                    Count = table.Column<long>(type: "bigint", nullable: false),
                    FirstSeen = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    LastSeen = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    Properties = table.Column<string>(type: "jsonb", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_graph_edges", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "graph_nodes",
                schema: "graph",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    OrganizationId = table.Column<Guid>(type: "uuid", nullable: false),
                    Type = table.Column<string>(type: "text", nullable: false),
                    Key = table.Column<string>(type: "text", nullable: false),
                    Origin = table.Column<string>(type: "text", nullable: false),
                    TenantId = table.Column<Guid>(type: "uuid", nullable: true),
                    WorkspaceId = table.Column<Guid>(type: "uuid", nullable: true),
                    Properties = table.Column<string>(type: "jsonb", nullable: false),
                    FirstSeen = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    LastSeen = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    RemovedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_graph_nodes", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "graph_state",
                schema: "graph",
                columns: table => new
                {
                    OrganizationId = table.Column<Guid>(type: "uuid", nullable: false),
                    BackfilledAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    ReconciledAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    NodeCount = table.Column<int>(type: "integer", nullable: false),
                    EdgeCount = table.Column<int>(type: "integer", nullable: false),
                    LimitReached = table.Column<string>(type: "text", nullable: true),
                    LimitReachedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_graph_state", x => x.OrganizationId);
                });

            migrationBuilder.CreateIndex(
                name: "IX_graph_edges_OrganizationId_FromId",
                schema: "graph",
                table: "graph_edges",
                columns: new[] { "OrganizationId", "FromId" });

            migrationBuilder.CreateIndex(
                name: "IX_graph_edges_OrganizationId_ToId",
                schema: "graph",
                table: "graph_edges",
                columns: new[] { "OrganizationId", "ToId" });

            migrationBuilder.CreateIndex(
                name: "IX_graph_edges_OrganizationId_Type_FromId_ToId",
                schema: "graph",
                table: "graph_edges",
                columns: new[] { "OrganizationId", "Type", "FromId", "ToId" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_graph_nodes_OrganizationId_Type_Key",
                schema: "graph",
                table: "graph_nodes",
                columns: new[] { "OrganizationId", "Type", "Key" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_graph_nodes_OrganizationId_Type_LastSeen",
                schema: "graph",
                table: "graph_nodes",
                columns: new[] { "OrganizationId", "Type", "LastSeen" });
            foreach (var table in new[] { "graph_nodes", "graph_edges", "graph_state" })
                migrationBuilder.Sql($"""
                    ALTER TABLE graph.{table} ENABLE ROW LEVEL SECURITY;
                    CREATE POLICY organization_scope ON graph.{table}
                        USING ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid)
                        WITH CHECK ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid);
                    """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "graph_edges",
                schema: "graph");

            migrationBuilder.DropTable(
                name: "graph_nodes",
                schema: "graph");

            migrationBuilder.DropTable(
                name: "graph_state",
                schema: "graph");
        }
    }
}
