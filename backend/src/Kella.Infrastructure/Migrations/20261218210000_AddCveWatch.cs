using System;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Kella.Infrastructure.Migrations
{
    /// <summary>CVE Watch: agent software snapshot + exposure state on servers. Additive columns.</summary>
    [DbContext(typeof(Data.KellaDbContext))]
    [Migration("20261218210000_AddCveWatch")]
    public partial class AddCveWatch : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>("SoftwareJson", "servers", "jsonb", nullable: false, defaultValue: "[]");
            migrationBuilder.AddColumn<DateTimeOffset>("SoftwareCheckedAt", "servers", "timestamp with time zone", nullable: true);
            migrationBuilder.AddColumn<string>("CveExposuresJson", "servers", "jsonb", nullable: false, defaultValue: "[]");
            migrationBuilder.AddColumn<DateTimeOffset>("CveCheckedAt", "servers", "timestamp with time zone", nullable: true);
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn("SoftwareJson", "servers");
            migrationBuilder.DropColumn("SoftwareCheckedAt", "servers");
            migrationBuilder.DropColumn("CveExposuresJson", "servers");
            migrationBuilder.DropColumn("CveCheckedAt", "servers");
        }
    }
}
