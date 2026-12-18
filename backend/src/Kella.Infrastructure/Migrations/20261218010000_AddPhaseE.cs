using System;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Kella.Infrastructure.Migrations
{
    /// <summary>Phase E: failed-service/container snapshots, keyword monitors,
    /// maintenance pause and alert reminders. Additive columns only.</summary>
    [DbContext(typeof(Data.KellaDbContext))]
    [Migration("20261218010000_AddPhaseE")]
    public partial class AddPhaseE : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<DateTimeOffset>("PausedUntil", "servers", "timestamp with time zone", nullable: true);
            migrationBuilder.AddColumn<string>("FailedServices", "servers", "jsonb", nullable: false, defaultValue: "[]");
            migrationBuilder.AddColumn<DateTimeOffset>("ServicesCheckedAt", "servers", "timestamp with time zone", nullable: true);
            migrationBuilder.AddColumn<string>("ContainersJson", "servers", "jsonb", nullable: false, defaultValue: "[]");
            migrationBuilder.AddColumn<DateTimeOffset>("ContainersCheckedAt", "servers", "timestamp with time zone", nullable: true);
            migrationBuilder.AddColumn<int>("ReminderCount", "incidents", "integer", nullable: false, defaultValue: 0);
            migrationBuilder.AddColumn<DateTimeOffset>("LastReminderAt", "incidents", "timestamp with time zone", nullable: true);
            migrationBuilder.AddColumn<string>("Keyword", "monitors", "text", nullable: true);
            migrationBuilder.AddColumn<bool>("KeywordMustContain", "monitors", "boolean", nullable: false, defaultValue: true);
            migrationBuilder.AddColumn<int>("ResponseTimeThresholdMs", "monitors", "integer", nullable: true);
            migrationBuilder.AddColumn<DateTimeOffset>("PausedUntil", "monitors", "timestamp with time zone", nullable: true);
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn("PausedUntil", "servers");
            migrationBuilder.DropColumn("FailedServices", "servers");
            migrationBuilder.DropColumn("ServicesCheckedAt", "servers");
            migrationBuilder.DropColumn("ContainersJson", "servers");
            migrationBuilder.DropColumn("ContainersCheckedAt", "servers");
            migrationBuilder.DropColumn("ReminderCount", "incidents");
            migrationBuilder.DropColumn("LastReminderAt", "incidents");
            migrationBuilder.DropColumn("Keyword", "monitors");
            migrationBuilder.DropColumn("KeywordMustContain", "monitors");
            migrationBuilder.DropColumn("ResponseTimeThresholdMs", "monitors");
            migrationBuilder.DropColumn("PausedUntil", "monitors");
        }
    }
}
