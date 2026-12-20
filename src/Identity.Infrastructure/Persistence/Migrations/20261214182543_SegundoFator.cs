using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Identity.Infrastructure.Persistence.Migrations
{
    public partial class SegundoFator : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "Methods",
                schema: "auth",
                table: "Sessions",
                type: "int",
                nullable: false,
                defaultValue: 1);

            migrationBuilder.CreateTable(
                name: "AccountPasskeys",
                schema: "auth",
                columns: table => new
                {
                    CredentialId = table.Column<byte[]>(type: "varbinary(1023)", maxLength: 1023, nullable: false),
                    UserId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Data = table.Column<string>(type: "nvarchar(max)", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AccountPasskeys", x => x.CredentialId)
                        .Annotation("SqlServer:Clustered", false);
                    table.ForeignKey(
                        name: "FK_AccountPasskeys_Accounts_UserId",
                        column: x => x.UserId,
                        principalSchema: "auth",
                        principalTable: "Accounts",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "AccountRecoveryCodes",
                schema: "auth",
                columns: table => new
                {
                    AccountId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    CodeHash = table.Column<byte[]>(type: "binary(32)", fixedLength: true, maxLength: 32, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AccountRecoveryCodes", x => new { x.AccountId, x.CodeHash });
                    table.ForeignKey(
                        name: "FK_AccountRecoveryCodes_Accounts_AccountId",
                        column: x => x.AccountId,
                        principalSchema: "auth",
                        principalTable: "Accounts",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "AccountTotpFactors",
                schema: "auth",
                columns: table => new
                {
                    AccountId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Nonce = table.Column<byte[]>(type: "varbinary(12)", maxLength: 12, nullable: false),
                    Ciphertext = table.Column<byte[]>(type: "varbinary(64)", maxLength: 64, nullable: false),
                    Tag = table.Column<byte[]>(type: "varbinary(16)", maxLength: 16, nullable: false),
                    Binding = table.Column<byte[]>(type: "varbinary(32)", maxLength: 32, nullable: false),
                    OpeningHash = table.Column<byte[]>(type: "varbinary(32)", maxLength: 32, nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    CorrelationId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    RecoveryId = table.Column<Guid>(type: "uniqueidentifier", nullable: true),
                    ConfirmedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    LastAcceptedStep = table.Column<long>(type: "bigint", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AccountTotpFactors", x => x.AccountId);
                    table.ForeignKey(
                        name: "FK_AccountTotpFactors_Accounts_AccountId",
                        column: x => x.AccountId,
                        principalSchema: "auth",
                        principalTable: "Accounts",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "MfaAuditEvents",
                schema: "audit",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    OccurredAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    Action = table.Column<int>(type: "int", nullable: false),
                    Result = table.Column<int>(type: "int", nullable: false),
                    CorrelationId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    RecoveryId = table.Column<Guid>(type: "uniqueidentifier", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_MfaAuditEvents", x => x.Id);
                    table.CheckConstraint("CK_MfaAuditEvents_Action", "[Action] IN (0, 1, 2, 3, 4, 5, 6, 7)");
                    table.CheckConstraint("CK_MfaAuditEvents_Result", "[Result] IN (0, 1, 2, 3)");
                });

            migrationBuilder.CreateTable(
                name: "MfaChallenges",
                schema: "auth",
                columns: table => new
                {
                    TokenHash = table.Column<byte[]>(type: "binary(32)", fixedLength: true, maxLength: 32, nullable: false),
                    AccountId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Purpose = table.Column<int>(type: "int", nullable: false),
                    Operation = table.Column<int>(type: "int", nullable: false),
                    SecurityStamp = table.Column<string>(type: "nvarchar(256)", maxLength: 256, nullable: false),
                    Binding = table.Column<byte[]>(type: "varbinary(32)", maxLength: 32, nullable: true),
                    State = table.Column<string>(type: "nvarchar(max)", nullable: true),
                    CorrelationId = table.Column<Guid>(type: "uniqueidentifier", nullable: true),
                    RecoveryId = table.Column<Guid>(type: "uniqueidentifier", nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_MfaChallenges", x => x.TokenHash);
                    table.ForeignKey(
                        name: "FK_MfaChallenges_Accounts_AccountId",
                        column: x => x.AccountId,
                        principalSchema: "auth",
                        principalTable: "Accounts",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "MfaRecoveries",
                schema: "auth",
                columns: table => new
                {
                    AccountId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    TokenHash = table.Column<byte[]>(type: "binary(32)", fixedLength: true, maxLength: 32, nullable: false),
                    IssuedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    ConsumedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    CorrelationId = table.Column<Guid>(type: "uniqueidentifier", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_MfaRecoveries", x => x.AccountId);
                    table.ForeignKey(
                        name: "FK_MfaRecoveries_Accounts_AccountId",
                        column: x => x.AccountId,
                        principalSchema: "auth",
                        principalTable: "Accounts",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_AccountPasskeys_UserId",
                schema: "auth",
                table: "AccountPasskeys",
                column: "UserId");

            migrationBuilder.CreateIndex(
                name: "IX_MfaAuditEvents_CorrelationId",
                schema: "audit",
                table: "MfaAuditEvents",
                column: "CorrelationId");

            migrationBuilder.CreateIndex(
                name: "IX_MfaAuditEvents_OccurredAt",
                schema: "audit",
                table: "MfaAuditEvents",
                column: "OccurredAt");

            migrationBuilder.CreateIndex(
                name: "IX_MfaChallenges_AccountId",
                schema: "auth",
                table: "MfaChallenges",
                column: "AccountId");

            migrationBuilder.CreateIndex(
                name: "IX_MfaChallenges_ExpiresAt",
                schema: "auth",
                table: "MfaChallenges",
                column: "ExpiresAt");

            migrationBuilder.Sql("EXEC (N'CREATE PROCEDURE [audit].[DeleteExpiredMfaAuditEvents] AS BEGIN DELETE FROM [audit].[MfaAuditEvents] WHERE [OccurredAt] < DATEADD(day, -365, SYSUTCDATETIME()); END');");

            migrationBuilder.Sql("IF DATABASE_PRINCIPAL_ID(N'identity_app') IS NULL CREATE ROLE [identity_app];");
            migrationBuilder.Sql("DENY INSERT ON [auth].[MfaRecoveries] TO [identity_app];");
            migrationBuilder.Sql("DENY UPDATE ON [auth].[MfaRecoveries] ([AccountId], [TokenHash], [IssuedAt], [ExpiresAt], [CorrelationId]) TO [identity_app];");
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("DROP PROCEDURE [audit].[DeleteExpiredMfaAuditEvents];");

            migrationBuilder.DropTable(
                name: "AccountPasskeys",
                schema: "auth");

            migrationBuilder.DropTable(
                name: "AccountRecoveryCodes",
                schema: "auth");

            migrationBuilder.DropTable(
                name: "AccountTotpFactors",
                schema: "auth");

            migrationBuilder.DropTable(
                name: "MfaAuditEvents",
                schema: "audit");

            migrationBuilder.DropTable(
                name: "MfaChallenges",
                schema: "auth");

            migrationBuilder.DropTable(
                name: "MfaRecoveries",
                schema: "auth");

            migrationBuilder.DropColumn(
                name: "Methods",
                schema: "auth",
                table: "Sessions");
        }
    }
}
