using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace SecureMessenger.Server.Migrations
{
    /// <inheritdoc />
    public partial class AddRecoveryBundle : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "RecoveryBundle",
                table: "Users",
                type: "text",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "RecoveryBundle",
                table: "Users");
        }
    }
}
