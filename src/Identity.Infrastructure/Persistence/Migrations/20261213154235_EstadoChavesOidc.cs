using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Identity.Infrastructure.Persistence.Migrations
{
    public partial class EstadoChavesOidc : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "OidcKeyState",
                schema: "auth",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false),
                    Generation = table.Column<int>(type: "int", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_OidcKeyState", x => x.Id);
                    table.CheckConstraint("CK_OidcKeyState_Singleton", "[Id] = 1");
                });

            migrationBuilder.Sql(
                """
                INSERT INTO [auth].[OidcKeyState] ([Id], [Generation])
                SELECT 1, MAX([Generation]) FROM [auth].[OidcKeys] HAVING COUNT(*) > 0;
                """);
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "OidcKeyState",
                schema: "auth");
        }
    }
}
