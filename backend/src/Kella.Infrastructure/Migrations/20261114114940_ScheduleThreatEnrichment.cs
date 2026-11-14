using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Kella.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class ScheduleThreatEnrichment : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "ReputationCheckDueAt",
                table: "findings",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_findings_OrganizationId_ReputationCheckDueAt",
                table: "findings",
                columns: new[] { "OrganizationId", "ReputationCheckDueAt" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_findings_OrganizationId_ReputationCheckDueAt",
                table: "findings");

            migrationBuilder.DropColumn(
                name: "ReputationCheckDueAt",
                table: "findings");
        }
    }
}
