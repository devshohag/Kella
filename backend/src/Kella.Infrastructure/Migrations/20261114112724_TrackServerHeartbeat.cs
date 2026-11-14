using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Kella.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class TrackServerHeartbeat : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "LastHeartbeatAt",
                table: "servers",
                type: "timestamp with time zone",
                nullable: true);
            migrationBuilder.Sql("""
                UPDATE servers AS s
                SET "LastHeartbeatAt" = h.latest
                FROM (
                    SELECT "OrganizationId", "ServerId", MAX("Ts") AS latest
                    FROM events
                    WHERE "Type" = 'server.heartbeat' AND "Ts" BETWEEN now() - interval '1 day' AND now()
                    GROUP BY "OrganizationId", "ServerId"
                ) AS h
                WHERE h."OrganizationId" = s."OrganizationId" AND h."ServerId" = s."Id";
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "LastHeartbeatAt",
                table: "servers");
        }
    }
}
