using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Kella.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class IncidentNotificationWorkflow : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<Guid>(
                name: "AssignedToId",
                table: "incidents",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "ReopenedAt",
                table: "incidents",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "Attempts",
                table: "alert_deliveries",
                type: "integer",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<string>(
                name: "DeliveryKey",
                table: "alert_deliveries",
                type: "text",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Destination",
                table: "alert_deliveries",
                type: "text",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "IsEscalation",
                table: "alert_deliveries",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "NextAttemptAt",
                table: "alert_deliveries",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "PayloadJson",
                table: "alert_deliveries",
                type: "jsonb",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ProviderId",
                table: "alert_deliveries",
                type: "text",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ProviderOutcome",
                table: "alert_deliveries",
                type: "text",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "UserId",
                table: "alert_deliveries",
                type: "uuid",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "notification_replies",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    OrganizationId = table.Column<Guid>(type: "uuid", nullable: false),
                    Provider = table.Column<string>(type: "text", nullable: false),
                    EventKey = table.Column<string>(type: "text", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_notification_replies", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_alert_deliveries_OrganizationId_Channel_ProviderId",
                table: "alert_deliveries",
                columns: new[] { "OrganizationId", "Channel", "ProviderId" });

            migrationBuilder.CreateIndex(
                name: "IX_alert_deliveries_OrganizationId_DeliveryKey",
                table: "alert_deliveries",
                columns: new[] { "OrganizationId", "DeliveryKey" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_alert_deliveries_OrganizationId_Status_NextAttemptAt",
                table: "alert_deliveries",
                columns: new[] { "OrganizationId", "Status", "NextAttemptAt" });

            migrationBuilder.CreateIndex(
                name: "IX_notification_replies_OrganizationId_Provider_EventKey",
                table: "notification_replies",
                columns: new[] { "OrganizationId", "Provider", "EventKey" },
                unique: true);

            migrationBuilder.Sql("""
                ALTER TABLE notification_replies ENABLE ROW LEVEL SECURITY;
                CREATE POLICY organization_scope ON notification_replies
                    USING ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid)
                    WITH CHECK ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid);
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "notification_replies");

            migrationBuilder.DropIndex(
                name: "IX_alert_deliveries_OrganizationId_Channel_ProviderId",
                table: "alert_deliveries");

            migrationBuilder.DropIndex(
                name: "IX_alert_deliveries_OrganizationId_DeliveryKey",
                table: "alert_deliveries");

            migrationBuilder.DropIndex(
                name: "IX_alert_deliveries_OrganizationId_Status_NextAttemptAt",
                table: "alert_deliveries");

            migrationBuilder.DropColumn(
                name: "AssignedToId",
                table: "incidents");

            migrationBuilder.DropColumn(
                name: "ReopenedAt",
                table: "incidents");

            migrationBuilder.DropColumn(
                name: "Attempts",
                table: "alert_deliveries");

            migrationBuilder.DropColumn(
                name: "DeliveryKey",
                table: "alert_deliveries");

            migrationBuilder.DropColumn(
                name: "Destination",
                table: "alert_deliveries");

            migrationBuilder.DropColumn(
                name: "IsEscalation",
                table: "alert_deliveries");

            migrationBuilder.DropColumn(
                name: "NextAttemptAt",
                table: "alert_deliveries");

            migrationBuilder.DropColumn(
                name: "PayloadJson",
                table: "alert_deliveries");

            migrationBuilder.DropColumn(
                name: "ProviderId",
                table: "alert_deliveries");

            migrationBuilder.DropColumn(
                name: "ProviderOutcome",
                table: "alert_deliveries");

            migrationBuilder.DropColumn(
                name: "UserId",
                table: "alert_deliveries");
        }
    }
}
