using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Identity.Infrastructure.Persistence.Migrations
{
    public partial class ExpurgoAuditoria : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql(
                """
                EXEC (N'CREATE PROCEDURE [audit].[DeleteExpiredAccessAuditEvents]
                AS
                BEGIN
                    DELETE FROM [audit].[AccessAuditEvents]
                    WHERE [OccurredAt] < DATEADD(day, -365, SYSUTCDATETIME());
                END');
                """);
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("DROP PROCEDURE [audit].[DeleteExpiredAccessAuditEvents];");
        }
    }
}
