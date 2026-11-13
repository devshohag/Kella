using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Kella.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class AddWorkspaceAssetOwnership : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<Guid>(
                name: "WorkspaceId",
                table: "incidents",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "WorkspaceId",
                table: "findings",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "WorkspaceId",
                table: "events",
                type: "uuid",
                nullable: true);

            migrationBuilder.AlterColumn<Guid>(
                name: "TenantId",
                table: "assets",
                type: "uuid",
                nullable: true,
                oldClrType: typeof(Guid),
                oldType: "uuid");

            migrationBuilder.AddColumn<Guid>(
                name: "WorkspaceId",
                table: "assets",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddUniqueConstraint(
                name: "AK_tenants_OrganizationId_Id",
                table: "tenants",
                columns: new[] { "OrganizationId", "Id" });

            migrationBuilder.AddUniqueConstraint(
                name: "AK_servers_OrganizationId_Id",
                table: "servers",
                columns: new[] { "OrganizationId", "Id" });

            migrationBuilder.CreateTable(
                name: "workspaces",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    OrganizationId = table.Column<Guid>(type: "uuid", nullable: false),
                    Name = table.Column<string>(type: "text", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_workspaces", x => x.Id);
                    table.UniqueConstraint("AK_workspaces_OrganizationId_Id", x => new { x.OrganizationId, x.Id });
                });

            migrationBuilder.CreateIndex(
                name: "IX_assets_OrganizationId_ServerId",
                table: "assets",
                columns: new[] { "OrganizationId", "ServerId" });

            migrationBuilder.CreateIndex(
                name: "IX_assets_OrganizationId_TenantId",
                table: "assets",
                columns: new[] { "OrganizationId", "TenantId" });

            migrationBuilder.CreateIndex(
                name: "IX_assets_OrganizationId_WorkspaceId",
                table: "assets",
                columns: new[] { "OrganizationId", "WorkspaceId" });

            migrationBuilder.CreateIndex(
                name: "IX_workspaces_OrganizationId_Name",
                table: "workspaces",
                columns: new[] { "OrganizationId", "Name" },
                unique: true);

            migrationBuilder.AddForeignKey(
                name: "FK_assets_servers_OrganizationId_ServerId",
                table: "assets",
                columns: new[] { "OrganizationId", "ServerId" },
                principalTable: "servers",
                principalColumns: new[] { "OrganizationId", "Id" },
                onDelete: ReferentialAction.Restrict);

            migrationBuilder.AddForeignKey(
                name: "FK_assets_tenants_OrganizationId_TenantId",
                table: "assets",
                columns: new[] { "OrganizationId", "TenantId" },
                principalTable: "tenants",
                principalColumns: new[] { "OrganizationId", "Id" },
                onDelete: ReferentialAction.Restrict);

            migrationBuilder.AddForeignKey(
                name: "FK_assets_workspaces_OrganizationId_WorkspaceId",
                table: "assets",
                columns: new[] { "OrganizationId", "WorkspaceId" },
                principalTable: "workspaces",
                principalColumns: new[] { "OrganizationId", "Id" },
                onDelete: ReferentialAction.Restrict);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("""
                DO $$
                BEGIN
                    IF EXISTS (SELECT 1 FROM assets WHERE "TenantId" IS NULL) THEN
                        RAISE EXCEPTION 'Assign a tenant to directly owned assets before downgrading.';
                    END IF;
                END $$;
                """);

            migrationBuilder.DropForeignKey(
                name: "FK_assets_servers_OrganizationId_ServerId",
                table: "assets");

            migrationBuilder.DropForeignKey(
                name: "FK_assets_tenants_OrganizationId_TenantId",
                table: "assets");

            migrationBuilder.DropForeignKey(
                name: "FK_assets_workspaces_OrganizationId_WorkspaceId",
                table: "assets");

            migrationBuilder.DropTable(
                name: "workspaces");

            migrationBuilder.DropUniqueConstraint(
                name: "AK_tenants_OrganizationId_Id",
                table: "tenants");

            migrationBuilder.DropUniqueConstraint(
                name: "AK_servers_OrganizationId_Id",
                table: "servers");

            migrationBuilder.DropIndex(
                name: "IX_assets_OrganizationId_ServerId",
                table: "assets");

            migrationBuilder.DropIndex(
                name: "IX_assets_OrganizationId_TenantId",
                table: "assets");

            migrationBuilder.DropIndex(
                name: "IX_assets_OrganizationId_WorkspaceId",
                table: "assets");

            migrationBuilder.DropColumn(
                name: "WorkspaceId",
                table: "incidents");

            migrationBuilder.DropColumn(
                name: "WorkspaceId",
                table: "findings");

            migrationBuilder.DropColumn(
                name: "WorkspaceId",
                table: "events");

            migrationBuilder.DropColumn(
                name: "WorkspaceId",
                table: "assets");

            migrationBuilder.AlterColumn<Guid>(
                name: "TenantId",
                table: "assets",
                type: "uuid",
                nullable: false,
                oldClrType: typeof(Guid),
                oldType: "uuid",
                oldNullable: true);
        }
    }
}
