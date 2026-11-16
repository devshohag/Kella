using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Kella.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class IncidentAnalysisJobs : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "incident_analysis_jobs",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    OrganizationId = table.Column<Guid>(type: "uuid", nullable: false),
                    IncidentId = table.Column<Guid>(type: "uuid", nullable: false),
                    SourceSeverity = table.Column<int>(type: "integer", nullable: false),
                    SourceReopenedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    Status = table.Column<string>(type: "text", nullable: false),
                    Attempts = table.Column<int>(type: "integer", nullable: false),
                    DueAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    ClaimedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    ManuallyRequestedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    Provider = table.Column<string>(type: "text", nullable: true),
                    Model = table.Column<string>(type: "text", nullable: true),
                    ContextVersion = table.Column<int>(type: "integer", nullable: false),
                    AnalysisJson = table.Column<string>(type: "jsonb", nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_incident_analysis_jobs", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_incident_analysis_jobs_OrganizationId_IncidentId",
                table: "incident_analysis_jobs",
                columns: new[] { "OrganizationId", "IncidentId" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_incident_analysis_jobs_OrganizationId_Status_DueAt",
                table: "incident_analysis_jobs",
                columns: new[] { "OrganizationId", "Status", "DueAt" });

            migrationBuilder.Sql("""
                ALTER TABLE incident_analysis_jobs ENABLE ROW LEVEL SECURITY;
                CREATE POLICY organization_scope ON incident_analysis_jobs
                    USING ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid)
                    WITH CHECK ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid);
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "incident_analysis_jobs");
        }
    }
}
