using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Kella.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class AddAppSumoLicensing : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "appsumo_events",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    LicenseKey = table.Column<Guid>(type: "uuid", nullable: false),
                    Event = table.Column<string>(type: "text", nullable: false),
                    EventTimestamp = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    PayloadJson = table.Column<string>(type: "jsonb", nullable: false),
                    ReceivedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_appsumo_events", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "appsumo_licenses",
                columns: table => new
                {
                    LicenseKey = table.Column<Guid>(type: "uuid", nullable: false),
                    OrganizationId = table.Column<Guid>(type: "uuid", nullable: true),
                    Tier = table.Column<int>(type: "integer", nullable: false),
                    Status = table.Column<string>(type: "text", nullable: false),
                    PrevLicenseKey = table.Column<Guid>(type: "uuid", nullable: true),
                    ParentLicenseKey = table.Column<Guid>(type: "uuid", nullable: true),
                    UnitQuantity = table.Column<int>(type: "integer", nullable: false),
                    ActivatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    DeactivatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    LastEvent = table.Column<string>(type: "text", nullable: true),
                    LastEventAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_appsumo_licenses", x => x.LicenseKey);
                });

            migrationBuilder.CreateTable(
                name: "org_alert_channels",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    OrganizationId = table.Column<Guid>(type: "uuid", nullable: false),
                    Kind = table.Column<string>(type: "text", nullable: false),
                    Name = table.Column<string>(type: "text", nullable: false),
                    Url = table.Column<string>(type: "text", nullable: false),
                    Secret = table.Column<string>(type: "text", nullable: true),
                    Enabled = table.Column<bool>(type: "boolean", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_org_alert_channels", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_appsumo_events_LicenseKey_Event_CreatedAt",
                table: "appsumo_events",
                columns: new[] { "LicenseKey", "Event", "CreatedAt" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_appsumo_licenses_OrganizationId",
                table: "appsumo_licenses",
                column: "OrganizationId");

            migrationBuilder.CreateIndex(
                name: "IX_org_alert_channels_OrganizationId_Kind_Enabled",
                table: "org_alert_channels",
                columns: new[] { "OrganizationId", "Kind", "Enabled" });

            migrationBuilder.Sql("""
                ALTER TABLE org_alert_channels ENABLE ROW LEVEL SECURITY;
                CREATE POLICY organization_scope ON org_alert_channels
                    USING ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid)
                    WITH CHECK ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid);
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "appsumo_events");

            migrationBuilder.DropTable(
                name: "appsumo_licenses");

            migrationBuilder.DropTable(
                name: "org_alert_channels");
        }
    }
}
