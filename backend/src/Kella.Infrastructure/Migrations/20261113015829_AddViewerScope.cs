using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Kella.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class AddViewerScope : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<Guid>(
                name: "TenantAccessId",
                table: "users",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "WorkspaceAccessId",
                table: "users",
                type: "uuid",
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_users_OrganizationId_TenantAccessId",
                table: "users",
                columns: new[] { "OrganizationId", "TenantAccessId" });

            migrationBuilder.CreateIndex(
                name: "IX_users_OrganizationId_WorkspaceAccessId",
                table: "users",
                columns: new[] { "OrganizationId", "WorkspaceAccessId" });

            migrationBuilder.AddForeignKey(
                name: "FK_users_tenants_OrganizationId_TenantAccessId",
                table: "users",
                columns: new[] { "OrganizationId", "TenantAccessId" },
                principalTable: "tenants",
                principalColumns: new[] { "OrganizationId", "Id" },
                onDelete: ReferentialAction.Restrict);

            migrationBuilder.AddForeignKey(
                name: "FK_users_workspaces_OrganizationId_WorkspaceAccessId",
                table: "users",
                columns: new[] { "OrganizationId", "WorkspaceAccessId" },
                principalTable: "workspaces",
                principalColumns: new[] { "OrganizationId", "Id" },
                onDelete: ReferentialAction.Restrict);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropForeignKey(
                name: "FK_users_tenants_OrganizationId_TenantAccessId",
                table: "users");

            migrationBuilder.DropForeignKey(
                name: "FK_users_workspaces_OrganizationId_WorkspaceAccessId",
                table: "users");

            migrationBuilder.DropIndex(
                name: "IX_users_OrganizationId_TenantAccessId",
                table: "users");

            migrationBuilder.DropIndex(
                name: "IX_users_OrganizationId_WorkspaceAccessId",
                table: "users");

            migrationBuilder.DropColumn(
                name: "TenantAccessId",
                table: "users");

            migrationBuilder.DropColumn(
                name: "WorkspaceAccessId",
                table: "users");
        }
    }
}
