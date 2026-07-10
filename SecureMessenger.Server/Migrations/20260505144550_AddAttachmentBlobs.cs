using System;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;

#nullable disable

namespace SecureMessenger.Server.Migrations
{
    /// <inheritdoc />
    public partial class AddAttachmentBlobs : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "AttachmentBlobs",
                columns: table => new
                {
                    Id = table.Column<int>(type: "integer", nullable: false)
                        .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                    FileId = table.Column<Guid>(type: "uuid", nullable: false),
                    SenderUsername = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    RecipientUsername = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    EncryptedFileName = table.Column<string>(type: "text", nullable: false),
                    EphemeralPublicKey = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    Nonce = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    Ciphertext = table.Column<string>(type: "text", nullable: false),
                    Signature = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    OriginalSizeBytes = table.Column<long>(type: "bigint", nullable: false),
                    MimeType = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    UploadedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    DownloadedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AttachmentBlobs", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_AttachmentBlobs_FileId",
                table: "AttachmentBlobs",
                column: "FileId",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_AttachmentBlobs_RecipientUsername_DownloadedAt",
                table: "AttachmentBlobs",
                columns: new[] { "RecipientUsername", "DownloadedAt" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "AttachmentBlobs");
        }
    }
}
