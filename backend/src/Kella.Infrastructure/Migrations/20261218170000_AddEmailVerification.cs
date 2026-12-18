using System;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Kella.Infrastructure.Migrations
{
    /// <summary>Email verification for direct Lite signup. Additive columns;
    /// existing users have no pending token and stay verified (grandfathered).</summary>
    [DbContext(typeof(Data.KellaDbContext))]
    [Migration("20261218170000_AddEmailVerification")]
    public partial class AddEmailVerification : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<DateTimeOffset>("EmailVerifiedAt", "users", "timestamp with time zone", nullable: true);
            migrationBuilder.AddColumn<string>("EmailVerifyTokenHash", "users", "text", nullable: true);
            migrationBuilder.AddColumn<DateTimeOffset>("EmailVerifyExpiresAt", "users", "timestamp with time zone", nullable: true);
            migrationBuilder.AddColumn<DateTimeOffset>("EmailVerifySentAt", "users", "timestamp with time zone", nullable: true);
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn("EmailVerifiedAt", "users");
            migrationBuilder.DropColumn("EmailVerifyTokenHash", "users");
            migrationBuilder.DropColumn("EmailVerifyExpiresAt", "users");
            migrationBuilder.DropColumn("EmailVerifySentAt", "users");
        }
    }
}
