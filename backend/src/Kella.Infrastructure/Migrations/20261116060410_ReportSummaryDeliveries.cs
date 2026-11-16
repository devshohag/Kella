using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Kella.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class ReportSummaryDeliveries : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "report_summary_deliveries",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    OrganizationId = table.Column<Guid>(type: "uuid", nullable: false),
                    RecipientId = table.Column<Guid>(type: "uuid", nullable: false),
                    PeriodKey = table.Column<string>(type: "text", nullable: false),
                    RecipientEmail = table.Column<string>(type: "text", nullable: false),
                    Subject = table.Column<string>(type: "text", nullable: false),
                    Body = table.Column<string>(type: "text", nullable: false),
                    Status = table.Column<string>(type: "text", nullable: false),
                    Attempts = table.Column<int>(type: "integer", nullable: false),
                    NextAttemptAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_report_summary_deliveries", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_report_summary_deliveries_OrganizationId_PeriodKey_Recipien~",
                table: "report_summary_deliveries",
                columns: new[] { "OrganizationId", "PeriodKey", "RecipientId" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_report_summary_deliveries_OrganizationId_Status_NextAttempt~",
                table: "report_summary_deliveries",
                columns: new[] { "OrganizationId", "Status", "NextAttemptAt" });

            migrationBuilder.Sql("""
                ALTER TABLE report_summary_deliveries ENABLE ROW LEVEL SECURITY;
                CREATE POLICY organization_scope ON report_summary_deliveries
                    USING ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid)
                    WITH CHECK ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid);
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "report_summary_deliveries");
        }
    }
}
