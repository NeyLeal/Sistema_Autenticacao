using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Identity.Infrastructure.Persistence.Migrations
{
    public partial class AutorizacaoPorPapeis : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.EnsureSchema(
                name: "audit");

            migrationBuilder.CreateTable(
                name: "AccessAuditEvents",
                schema: "audit",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    OccurredAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    Action = table.Column<int>(type: "int", nullable: false),
                    Result = table.Column<int>(type: "int", nullable: false),
                    CorrelationId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    ApplicationId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    RoleId = table.Column<Guid>(type: "uniqueidentifier", nullable: true),
                    PermissionId = table.Column<Guid>(type: "uniqueidentifier", nullable: true),
                    OrganizationId = table.Column<Guid>(type: "uniqueidentifier", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AccessAuditEvents", x => x.Id);
                    table.CheckConstraint("CK_AccessAuditEvents_Action", "[Action] IN (0, 1, 2, 3, 4, 5, 6, 7)");
                    table.CheckConstraint("CK_AccessAuditEvents_Result", "[Result] IN (0)");
                });

            migrationBuilder.CreateTable(
                name: "ApplicationPermissions",
                schema: "auth",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    ApplicationId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Name = table.Column<string>(type: "varchar(64)", unicode: false, maxLength: 64, nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ApplicationPermissions", x => x.Id);
                    table.UniqueConstraint("AK_ApplicationPermissions_Id_ApplicationId", x => new { x.Id, x.ApplicationId });
                    table.ForeignKey(
                        name: "FK_ApplicationPermissions_OpenIddictApplications_ApplicationId",
                        column: x => x.ApplicationId,
                        principalSchema: "auth",
                        principalTable: "OpenIddictApplications",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "ApplicationRoles",
                schema: "auth",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    ApplicationId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Name = table.Column<string>(type: "varchar(64)", unicode: false, maxLength: 64, nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ApplicationRoles", x => x.Id);
                    table.UniqueConstraint("AK_ApplicationRoles_Id_ApplicationId", x => new { x.Id, x.ApplicationId });
                    table.ForeignKey(
                        name: "FK_ApplicationRoles_OpenIddictApplications_ApplicationId",
                        column: x => x.ApplicationId,
                        principalSchema: "auth",
                        principalTable: "OpenIddictApplications",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "ApplicationRoleAssignments",
                schema: "auth",
                columns: table => new
                {
                    AccountId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    OrganizationId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    RoleId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ApplicationRoleAssignments", x => new { x.AccountId, x.OrganizationId, x.RoleId });
                    table.ForeignKey(
                        name: "FK_ApplicationRoleAssignments_ApplicationRoles_RoleId",
                        column: x => x.RoleId,
                        principalSchema: "auth",
                        principalTable: "ApplicationRoles",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_ApplicationRoleAssignments_OrganizationMemberships_AccountId_OrganizationId",
                        columns: x => new { x.AccountId, x.OrganizationId },
                        principalSchema: "auth",
                        principalTable: "OrganizationMemberships",
                        principalColumns: new[] { "AccountId", "OrganizationId" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "ApplicationRolePermissions",
                schema: "auth",
                columns: table => new
                {
                    RoleId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    PermissionId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    ApplicationId = table.Column<Guid>(type: "uniqueidentifier", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ApplicationRolePermissions", x => new { x.RoleId, x.PermissionId });
                    table.ForeignKey(
                        name: "FK_ApplicationRolePermissions_ApplicationPermissions_PermissionId_ApplicationId",
                        columns: x => new { x.PermissionId, x.ApplicationId },
                        principalSchema: "auth",
                        principalTable: "ApplicationPermissions",
                        principalColumns: new[] { "Id", "ApplicationId" },
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_ApplicationRolePermissions_ApplicationRoles_RoleId_ApplicationId",
                        columns: x => new { x.RoleId, x.ApplicationId },
                        principalSchema: "auth",
                        principalTable: "ApplicationRoles",
                        principalColumns: new[] { "Id", "ApplicationId" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_AccessAuditEvents_OccurredAt",
                schema: "audit",
                table: "AccessAuditEvents",
                column: "OccurredAt");

            migrationBuilder.CreateIndex(
                name: "IX_ApplicationPermissions_ApplicationId_Name",
                schema: "auth",
                table: "ApplicationPermissions",
                columns: new[] { "ApplicationId", "Name" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_ApplicationRoleAssignments_RoleId",
                schema: "auth",
                table: "ApplicationRoleAssignments",
                column: "RoleId");

            migrationBuilder.CreateIndex(
                name: "IX_ApplicationRolePermissions_PermissionId_ApplicationId",
                schema: "auth",
                table: "ApplicationRolePermissions",
                columns: new[] { "PermissionId", "ApplicationId" });

            migrationBuilder.CreateIndex(
                name: "IX_ApplicationRolePermissions_RoleId_ApplicationId",
                schema: "auth",
                table: "ApplicationRolePermissions",
                columns: new[] { "RoleId", "ApplicationId" });

            migrationBuilder.CreateIndex(
                name: "IX_ApplicationRoles_ApplicationId_Name",
                schema: "auth",
                table: "ApplicationRoles",
                columns: new[] { "ApplicationId", "Name" },
                unique: true);
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "AccessAuditEvents",
                schema: "audit");

            migrationBuilder.DropTable(
                name: "ApplicationRoleAssignments",
                schema: "auth");

            migrationBuilder.DropTable(
                name: "ApplicationRolePermissions",
                schema: "auth");

            migrationBuilder.DropTable(
                name: "ApplicationPermissions",
                schema: "auth");

            migrationBuilder.DropTable(
                name: "ApplicationRoles",
                schema: "auth");
        }
    }
}
