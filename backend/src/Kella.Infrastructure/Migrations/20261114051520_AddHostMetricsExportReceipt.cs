using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Kella.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class AddHostMetricsExportReceipt : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "MetricsExportedAt",
                table: "event_receipts",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_event_receipts_OrganizationId_MetricsExportedAt_EventTs",
                table: "event_receipts",
                columns: new[] { "OrganizationId", "MetricsExportedAt", "EventTs" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_event_receipts_OrganizationId_MetricsExportedAt_EventTs",
                table: "event_receipts");

            migrationBuilder.DropColumn(
                name: "MetricsExportedAt",
                table: "event_receipts");
        }
    }
}
