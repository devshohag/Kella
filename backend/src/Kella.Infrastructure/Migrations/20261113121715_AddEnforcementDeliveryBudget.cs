using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Kella.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class AddEnforcementDeliveryBudget : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "EnforcementDeliveredAt",
                table: "agent_commands",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_agent_commands_EnforcementDeliveredAt",
                table: "agent_commands",
                column: "EnforcementDeliveredAt");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_agent_commands_EnforcementDeliveredAt",
                table: "agent_commands");

            migrationBuilder.DropColumn(
                name: "EnforcementDeliveredAt",
                table: "agent_commands");
        }
    }
}
