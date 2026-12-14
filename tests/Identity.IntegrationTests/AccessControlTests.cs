using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Identity.Api.AccessControl;
using Identity.Api.Commands;
using Identity.Application.AccessControl;
using Identity.Application.Oidc;
using Identity.Domain.AccessControl;
using Identity.Domain.Accounts;
using Identity.Domain.Organizations;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using static Identity.IntegrationTests.AccessControlHarness;

namespace Identity.IntegrationTests;

public sealed class AccessControlTests(DatabaseFixture database) : IClassFixture<DatabaseFixture>
{
    private const string Inactive = "{\"active\":false}";

    [Fact]
    public async Task Commands_RepeatedChanges_DoNotDuplicateRowsOrAuditEvents()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceWithRoleAsync("pedidos.ler");
        await oidc.ApplyAsync("atribuir-papel", resource.Id, Role, oidc.Email);
        string[][] repeated =
        [
            ["criar-permissao", resource.Id, "pedidos.ler"],
            ["criar-papel", resource.Id, Role],
            ["incluir-permissao", resource.Id, Role, "pedidos.ler"],
            ["atribuir-papel", resource.Id, Role, oidc.Email]
        ];

        foreach (var arguments in repeated)
        {
            var (code, output) = await oidc.ManageAsync(arguments);

            Assert.Equal((AccessControlCommand.Success, "sem_alteracao"), (code, output));
        }

        var (_, listed) = await oidc.ManageAsync("listar", resource.Id, oidc.Email);
        Assert.Contains("papel gestor: pedidos.ler", listed, StringComparison.Ordinal);
        Assert.Equal(
            [
                AccessAuditAction.PermissionCreated,
                AccessAuditAction.RoleCreated,
                AccessAuditAction.PermissionIncluded,
                AccessAuditAction.RoleAssigned
            ],
            (await AuditAsync(resource.Id)).Order());

        await oidc.ApplyAsync("remover-papel", resource.Id, Role, oidc.Email);
        await oidc.ApplyAsync("remover-papel", resource.Id, Role, oidc.Email);
        await oidc.ApplyAsync("retirar-permissao", resource.Id, Role, "pedidos.ler");
        await oidc.ApplyAsync("retirar-permissao", resource.Id, Role, "pedidos.ler");

        Assert.Equal(6, (await AuditAsync(resource.Id)).Length);
    }

    [Fact]
    public async Task Commands_ConcurrentCreation_LeavesOneRowAndOneAuditEvent()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();

        var results = await Task.WhenAll(Enumerable.Range(0, 6)
            .Select(_ => oidc.ManageAsync("criar-papel", resource.Id, Role)));

        Assert.All(results, result => Assert.Equal(AccessControlCommand.Success, result.Code));
        var applicationId = await ApplicationIdAsync(resource.Id);
        await using var context = database.CreateAdministrativeContext();
        Assert.Equal(1, await context.ApplicationRoles.CountAsync(
            role => role.ApplicationId == applicationId, TestContext.Current.CancellationToken));
        Assert.Equal([AccessAuditAction.RoleCreated], await AuditAsync(resource.Id));
    }

    [Fact]
    public async Task Commands_RefuseInvalidRequestsWithoutChangingAnything()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceWithRoleAsync("pedidos.ler");
        var application = await oidc.RegisterApplicationAsync(resource.Id);
        var service = await oidc.RegisterServiceAsync(resource.Id);
        var before = await AuditAsync(resource.Id);
        (string[] Arguments, string Output)[] refused =
        [
            (["criar-papel", "inexistente", "leitor"], "recurso_inexistente"),
            (["criar-papel", application.Id, "leitor"], "recurso_inexistente"),
            (["criar-papel", resource.Id, "Leitor"], "nome_invalido"),
            (["incluir-permissao", resource.Id, "ausente", "pedidos.ler"], "papel_inexistente"),
            (["incluir-permissao", resource.Id, Role, "ausente"], "permissao_inexistente"),
            (["atribuir-papel", resource.Id, Role, "ninguem@example.com"], "conta_inexistente"),
            (["atribuir-papel", resource.Id, Role, oidc.Email, Guid.NewGuid().ToString()],
                "sem_vinculo_com_a_organizacao"),
            (["permitir-papeis", "inexistente"], "cliente_inexistente"),
            (["permitir-papeis", service.Id], "cliente_sem_fluxo_de_pessoa")
        ];

        foreach (var (arguments, expected) in refused)
        {
            var (code, output) = await oidc.ManageAsync(arguments);

            Assert.Equal((AccessControlCommand.Failure, expected), (code, output));
        }

        Assert.Equal(AccessControlCommand.Usage, (await oidc.ManageAsync("apagar", resource.Id)).Code);
        Assert.Equal(before, await AuditAsync(resource.Id));
    }

    [Fact]
    public async Task Commands_WhenTheAuditEventCannotBeStored_LeaveNoChange()
    {
        await using var oidc = await StartAsync();
        var scenario = await oidc.ArrangeAsync();
        var cancellation = TestContext.Current.CancellationToken;
        await using var context = database.CreateAdministrativeContext();
        var (_, person) = await context.PersonAsync(oidc.Email);
        await SetPermissionAsync("DENY INSERT ON audit.AccessAuditEvents");

        try
        {
            await Assert.ThrowsAnyAsync<Exception>(
                () => oidc.ManageAsync("criar-papel", scenario.Resource.Id, "leitor"));
            await Assert.ThrowsAnyAsync<Exception>(
                () => oidc.ManageAsync("remover-papel", scenario.Resource.Id, Role, oidc.Email));
        }
        finally
        {
            await SetPermissionAsync("REVOKE INSERT ON audit.AccessAuditEvents");
        }

        Assert.False(await context.ApplicationRoles.AnyAsync(role => role.Name == "leitor", cancellation));
        Assert.True(await oidc.IsPermittedAsync(scenario.Resource, person));
    }

    [Fact]
    public async Task Database_RefusesLinksAcrossApplicationsAndOutsideMemberships()
    {
        await using var oidc = await StartAsync();
        var first = await oidc.RegisterResourceWithRoleAsync("pedidos.ler");
        var second = await oidc.RegisterResourceWithRoleAsync("pedidos.ler");
        var firstId = await ApplicationIdAsync(first.Id);
        var secondId = await ApplicationIdAsync(second.Id);
        var cancellation = TestContext.Current.CancellationToken;
        await using var context = database.CreateAdministrativeContext();
        var role = await context.ApplicationRoles.SingleAsync(item => item.ApplicationId == firstId, cancellation);
        var foreign = await context.ApplicationPermissions
            .SingleAsync(item => item.ApplicationId == secondId, cancellation);
        var (accountId, _) = await context.PersonAsync(oidc.Email);

        context.ApplicationRolePermissions.Add(new RolePermissionLink(role.Id, foreign.Id, firstId));
        await Assert.ThrowsAsync<DbUpdateException>(() => context.SaveChangesAsync(cancellation));
        context.ChangeTracker.Clear();
        context.ApplicationRoleAssignments.Add(
            new ApplicationRoleAssignment(accountId, Guid.NewGuid(), role.Id, DateTimeOffset.UtcNow));
        await Assert.ThrowsAsync<DbUpdateException>(() => context.SaveChangesAsync(cancellation));
    }

    [Fact]
    public async Task Audit_Purge_DeletesOnlyEventsOlderThanTheRetention()
    {
        await using var oidc = await StartAsync();
        var cancellation = TestContext.Current.CancellationToken;
        var applicationId = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;
        await using var context = database.CreateAdministrativeContext();
        context.AccessAuditEvents.AddRange(
            Event(applicationId, now - AccessAuditEvent.Retention - TimeSpan.FromDays(1)),
            Event(applicationId, now - AccessAuditEvent.Retention + TimeSpan.FromDays(1)));
        await context.SaveChangesAsync(cancellation);
        await using var scope = oidc.Host.Services.CreateAsyncScope();

        await scope.ServiceProvider.GetRequiredService<IAccessStore>()
            .DeleteExpiredAuditAsync(cancellation);

        Assert.Equal(1, await context.AccessAuditEvents
            .CountAsync(audit => audit.ApplicationId == applicationId, cancellation));
    }

    [Fact]
    public async Task RolesScope_RequiresExplicitClientRegistration()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();
        var client = await oidc.RegisterApplicationAsync(resource.Id);

        using var refused = await oidc.AuthorizeAsync(oidc.AuthorizeQuery(clientId: client.Id, scope: RolesScope));
        await oidc.ApplyAsync("permitir-papeis", client.Id);
        var tokens = await oidc.LoginWithScopeAsync(client);

        Assert.DoesNotContain("code=", refused.Headers.Location?.Query ?? string.Empty, StringComparison.Ordinal);
        Assert.Contains("roles", tokens.Text("scope").Split(' '));
    }

    [Fact]
    public async Task RolesScope_WithdrawnBeforeRefresh_LeavesTheRefreshedTokenWithoutRoles()
    {
        await using var oidc = await StartAsync();
        var scenario = await oidc.ArrangeAsync();
        var tokens = await oidc.LoginWithScopeAsync(scenario.Client);

        await oidc.ApplyAsync("retirar-papeis", scenario.Client.Id);
        var old = await oidc.IntrospectAsync(scenario.Resource, tokens.Text("access_token"));
        var (status, refreshed, _) = await oidc.RefreshAsAsync(scenario.Client, tokens.Text("refresh_token"));
        Assert.Equal(HttpStatusCode.OK, status);
        var introspected = await oidc.IntrospectAsync(scenario.Resource, refreshed.Text("access_token"));
        var (_, userInfo) = await oidc.UserInfoAsync(refreshed.Text("access_token"));

        Assert.Empty(old.Names("roles"));
        Assert.DoesNotContain("roles", introspected.Text("scope").Split(' '));
        Assert.Empty(introspected.Names("roles"));
        Assert.Empty(userInfo.Names("roles"));
        Assert.Empty(userInfo.Names("permissions"));
    }

    [Fact]
    public async Task Claims_ShowOnlyTheDestinationApplicationAndFollowRemovalInAnotherInstance()
    {
        await using var oidc = await StartAsync();
        var scenario = await oidc.ArrangeAsync();
        var other = await oidc.RegisterResourceWithRoleAsync("faturas.pagar");
        await oidc.ApplyAsync("atribuir-papel", other.Id, Role, oidc.Email);
        var tokens = await oidc.LoginWithScopeAsync(scenario.Client);
        var access = tokens.Text("access_token");

        var (_, userInfo) = await oidc.UserInfoAsync(access);
        var introspected = await oidc.IntrospectAsync(scenario.Resource, access);
        var (_, foreign) = await oidc.PostTokenAsync(OidcKeyHarness.IntrospectionPath, other, access);
        await using var second = await OidcHarness.StartAsync(
            database.ApplicationConnectionString, register: false, signIn: false, account: false);
        await second.ApplyAsync("retirar-permissao", scenario.Resource.Id, Role, "pedidos.ler");
        var (_, withoutPermission) = await oidc.UserInfoAsync(access);
        await second.ApplyAsync("remover-papel", scenario.Resource.Id, Role, oidc.Email);
        var (_, afterRemoval) = await oidc.UserInfoAsync(access);
        var introspectedAfterRemoval = await oidc.IntrospectAsync(scenario.Resource, access);

        Assert.Equal([Role], userInfo.Names("roles"));
        Assert.Equal(["pedidos.ler"], userInfo.Names("permissions"));
        Assert.Equal([Role], introspected.Names("roles"));
        Assert.Equal(["pedidos.ler"], introspected.Names("permissions"));
        Assert.Equal(Inactive, string.Concat(foreign.Where(character => !char.IsWhiteSpace(character))));
        Assert.Equal([Role], withoutPermission.Names("roles"));
        Assert.Empty(withoutPermission.Names("permissions"));
        Assert.Empty(afterRemoval.Names("roles"));
        Assert.Empty(introspectedAfterRemoval.Names("roles"));
        Assert.True(introspectedAfterRemoval.GetProperty("active").GetBoolean());
    }

    [Fact]
    public async Task Claims_AreOmittedWithoutTheScopeAndForServiceTokens()
    {
        await using var oidc = await StartAsync();
        var scenario = await oidc.ArrangeAsync();
        var service = await oidc.RegisterServiceAsync(scenario.Resource.Id);
        var tokens = await oidc.LoginWithScopeAsync(scenario.Client, OidcHarness.FullScope);

        var introspected = await oidc.IntrospectAsync(scenario.Resource, tokens.Text("access_token"));
        var (_, userInfo) = await oidc.UserInfoAsync(tokens.Text("access_token"));
        var (serviceStatus, _, _) = await oidc.ServiceTokenAsync(service, "roles");
        var (_, issued, _) = await oidc.ServiceTokenAsync(service);
        var serviceClaims = await oidc.IntrospectAsync(scenario.Resource, issued.Text("access_token"));

        Assert.Empty(introspected.Names("roles"));
        Assert.Empty(userInfo.Names("roles"));
        Assert.Equal(HttpStatusCode.BadRequest, serviceStatus);
        Assert.Empty(serviceClaims.Names("roles"));
        Assert.Empty(serviceClaims.Names("permissions"));
    }

    [Fact]
    public async Task UserInfo_WithMoreThanOneDestination_OmitsRoles()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceWithRoleAsync("pedidos.ler");
        var other = await oidc.RegisterResourceAsync();
        var client = await oidc.RegisterApplicationAsync(resource.Id, other.Id);
        await oidc.ApplyAsync("permitir-papeis", client.Id);
        await oidc.ApplyAsync("atribuir-papel", resource.Id, Role, oidc.Email);
        var tokens = await oidc.LoginWithScopeAsync(client);

        var (status, userInfo) = await oidc.UserInfoAsync(tokens.Text("access_token"));
        var introspected = await oidc.IntrospectAsync(resource, tokens.Text("access_token"));

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Empty(userInfo.Names("roles"));
        Assert.Empty(userInfo.Names("permissions"));
        Assert.Equal([Role], introspected.Names("roles"));
    }

    [Fact]
    public async Task Decision_DenialsHaveTheSameResponseWhateverTheReason()
    {
        await using var oidc = await StartAsync();
        var scenario = await oidc.ArrangeAsync();
        var other = await oidc.RegisterResourceWithRoleAsync("faturas.pagar");
        await using var context = database.CreateAdministrativeContext();
        var (_, person) = await context.PersonAsync(oidc.Email);
        var authorization = Basic(scenario.Resource);
        (string Sub, string Permission, Guid? Organization)[] denied =
        [
            (Guid.NewGuid().ToString(), "pedidos.ler", null),
            ("servico-qualquer", "pedidos.ler", null),
            (person.ToString(), "ausente", null),
            (person.ToString(), "faturas.pagar", null),
            (person.ToString(), "pedidos.ler", Guid.NewGuid())
        ];
        var fingerprints = new List<string>();

        foreach (var (sub, permission, organization) in denied)
        {
            using var response = await oidc.AskAsync(
                authorization, new { sub, permissao = permission, organizacao = organization });
            fingerprints.Add(await RegistrationHost.FingerprintAsync(response));
        }

        Assert.True(await oidc.IsPermittedAsync(scenario.Resource, person));
        Assert.True(await oidc.IsPermittedAsync(scenario.Resource, person, organization: Organization.DefaultId));
        Assert.False(await oidc.IsPermittedAsync(other, person));
        var single = Assert.Single(fingerprints.Distinct());
        Assert.StartsWith("200", single, StringComparison.Ordinal);
        Assert.EndsWith("{\"permitido\":false}", single, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Decision_OfSubjectThatIsAlsoAClientIdentifier_IsDenied(bool withOrganization)
    {
        await using var oidc = await StartAsync();
        var scenario = await oidc.ArrangeAsync();
        await using var context = database.CreateAdministrativeContext();
        var (_, person) = await context.PersonAsync(oidc.Email);
        Guid? organization = withOrganization ? Organization.DefaultId : null;
        Assert.True(await oidc.IsPermittedAsync(scenario.Resource, person, organization: organization));

        var registered = await oidc.RegisterAsync(new ClientRegistrationRequest(
            person.ToString(),
            "Serviço homônimo",
            true,
            false,
            [],
            [],
            Audiences: [scenario.Resource.Id],
            ServiceScopes: ["pedidos.sincronizar"]));

        Assert.Equal(ClientRegistrationStatus.Registered, registered.Status);
        Assert.False(await oidc.IsPermittedAsync(scenario.Resource, person, organization: organization));
    }

    [Fact]
    public async Task Decision_DenialsTakeComparableTimeWhateverTheReason()
    {
        await using var oidc = await StartAsync();
        var scenario = await oidc.ArrangeAsync();
        var service = await oidc.RegisterServiceAsync(scenario.Resource.Id);
        await using var context = database.CreateAdministrativeContext();
        var (accountId, person) = await context.PersonAsync(oidc.Email);
        var authorization = Basic(scenario.Resource);
        object[] active =
        [
            new { sub = Guid.NewGuid(), permissao = "pedidos.ler" },
            new { sub = service.Id, permissao = "pedidos.ler" },
            new { sub = person, permissao = "ausente" },
            new { sub = person, permissao = "pedidos.ler", organizacao = Guid.NewGuid() }
        ];
        await MedianTimesAsync(oidc, authorization, active);

        var medians = await MedianTimesAsync(oidc, authorization, active);
        await context.Users.Where(user => user.Id == accountId).ExecuteUpdateAsync(
            set => set.SetProperty(user => user.Status, AccountStatus.Disabled),
            TestContext.Current.CancellationToken);
        var disabled = await MedianTimesAsync(oidc, authorization, [new { sub = person, permissao = "pedidos.ler" }]);

        double[] all = [.. medians, .. disabled];
        Assert.True(all.Max() - all.Min() < 250, string.Join("; ", all));
    }

    [Theory]
    [InlineData("disabled")]
    [InlineData("pending")]
    [InlineData("unconfirmed")]
    [InlineData("locked")]
    [InlineData("membership")]
    public async Task Decision_OfIneligiblePerson_IsDeniedAtTheNextQuery(string reason)
    {
        await using var oidc = await StartAsync();
        var scenario = await oidc.ArrangeAsync();
        var tokens = await oidc.LoginWithScopeAsync(scenario.Client);
        var cancellation = TestContext.Current.CancellationToken;
        await using var context = database.CreateAdministrativeContext();
        var (accountId, person) = await context.PersonAsync(oidc.Email);
        Assert.True(await oidc.IsPermittedAsync(scenario.Resource, person));
        using var nobody = await oidc.AskAsync(
            Basic(scenario.Resource), new { sub = Guid.NewGuid(), permissao = "pedidos.ler" });
        var expected = await RegistrationHost.FingerprintAsync(nobody);
        var account = context.Users.Where(user => user.Id == accountId);
        var later = DateTimeOffset.UtcNow.AddHours(1);

        await (reason switch
        {
            "disabled" => account.ExecuteUpdateAsync(
                set => set.SetProperty(user => user.Status, AccountStatus.Disabled), cancellation),
            "pending" => account.ExecuteUpdateAsync(
                set => set.SetProperty(user => user.Status, AccountStatus.Pending), cancellation),
            "unconfirmed" => account.ExecuteUpdateAsync(
                set => set.SetProperty(user => user.EmailConfirmed, false), cancellation),
            "locked" => account.ExecuteUpdateAsync(
                set => set.SetProperty(user => user.LockoutEnd, later), cancellation),
            _ => RemoveMembershipAsync(accountId)
        });
        var (_, raw) = await oidc.PostTokenAsync(
            OidcKeyHarness.IntrospectionPath, scenario.Resource, tokens.Text("access_token"));

        using var denied = await oidc.AskAsync(
            Basic(scenario.Resource), new { sub = person, permissao = "pedidos.ler" });
        Assert.Equal(expected, await RegistrationHost.FingerprintAsync(denied));
        Assert.False(await oidc.IsPermittedAsync(scenario.Resource, person));
        Assert.DoesNotContain("pedidos.ler", raw, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Organizations_WithMoreThanOne_AreNeverGuessed()
    {
        await using var oidc = await StartAsync();
        var scenario = await oidc.ArrangeAsync();
        var tokens = await oidc.LoginWithScopeAsync(scenario.Client);
        var cancellation = TestContext.Current.CancellationToken;
        await using var context = database.CreateAdministrativeContext();
        var (accountId, person) = await context.PersonAsync(oidc.Email);
        var second = new Organization(Guid.CreateVersion7(), "Segunda", DateTimeOffset.UtcNow);
        context.Organizations.Add(second);
        context.Memberships.Add(new OrganizationMembership(
            accountId, second.Id, DateTimeOffset.UtcNow, isAdministrator: true));
        await context.SaveChangesAsync(cancellation);

        var ambiguous = await oidc.ManageAsync("atribuir-papel", scenario.Resource.Id, Role, oidc.Email);
        var introspected = await oidc.IntrospectAsync(scenario.Resource, tokens.Text("access_token"));
        var (_, userInfo) = await oidc.UserInfoAsync(tokens.Text("access_token"));

        Assert.Equal((AccessControlCommand.Failure, "informe_a_organizacao"), ambiguous);
        Assert.Empty(introspected.Names("roles"));
        Assert.Empty(userInfo.Names("roles"));
        Assert.False(await oidc.IsPermittedAsync(scenario.Resource, person));
        Assert.True(await oidc.IsPermittedAsync(scenario.Resource, person, organization: Organization.DefaultId));
        Assert.False(await oidc.IsPermittedAsync(scenario.Resource, person, organization: second.Id));

        await oidc.ApplyAsync("atribuir-papel", scenario.Resource.Id, Role, oidc.Email, second.Id.ToString());

        Assert.True(await oidc.IsPermittedAsync(scenario.Resource, person, organization: second.Id));
    }

    [Fact]
    public async Task Decision_AcceptsOnlyTheCredentialOfAConfidentialResource()
    {
        await using var oidc = await StartAsync();
        var scenario = await oidc.ArrangeAsync();
        var service = await oidc.RegisterServiceAsync(scenario.Resource.Id);
        var publicId = $"pub-{Guid.NewGuid():N}"[..20];
        var registered = await oidc.RegisterAsync(
            new ClientRegistrationRequest(publicId, "Público", false, true, [OidcHarness.Redirect], []));
        Assert.Equal(ClientRegistrationStatus.Registered, registered.Status);
        var tokens = await oidc.LoginWithScopeAsync(scenario.Client);
        AuthenticationHeaderValue?[] refused =
        [
            null,
            Basic((scenario.Resource.Id, "segredo-errado")),
            Basic(("inexistente", "segredo")),
            Basic((publicId, "segredo")),
            Basic(scenario.Client),
            Basic(service),
            new AuthenticationHeaderValue("Basic", "isto-nao-e-base64!"),
            new AuthenticationHeaderValue("Bearer", tokens.Text("access_token"))
        ];
        var question = new { sub = Guid.NewGuid(), permissao = "pedidos.ler" };

        foreach (var authorization in refused)
        {
            using var response = await oidc.AskAsync(authorization, question);

            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.True(response.Headers.CacheControl?.NoStore);
            Assert.Equal("Basic", Assert.Single(response.Headers.WwwAuthenticate).Scheme);
            Assert.Equal(["credenciais_invalidas"], await RegistrationHost.CodesAsync(response));
        }

        using var session = await oidc.Browser.SendAsync(HttpMethod.Post, DecisionPath);
        Assert.Equal(HttpStatusCode.Unauthorized, session.StatusCode);
    }

    [Theory]
    [InlineData("{")]
    [InlineData("{}")]
    [InlineData("""{"sub":"abc","permissao":"Maiuscula"}""")]
    [InlineData("""{"sub":123,"permissao":"pedidos.ler"}""")]
    [InlineData("""{"sub":"abc","permissao":"pedidos.ler","organizacao":"x"}""")]
    public async Task Decision_RefusesInvalidInput(string body)
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();

        using var response = await oidc.AskAsync(Basic(resource), body);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(["corpo_invalido"], await RegistrationHost.CodesAsync(response));
    }

    [Fact]
    public async Task Decision_RefusesOversizedBodies()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();

        using var response = await oidc.AskAsync(
            Basic(resource), new { sub = new string('a', 8000), permissao = "pedidos.ler" });

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
    }

    [Fact]
    public async Task Decision_OverTheAddressQuota_ReturnsTooManyRequests()
    {
        await using var oidc = await StartAsync(new() { ["RateLimits:ServiceRequestsPerMinutePerAddress"] = "2" });
        var resource = await oidc.RegisterResourceAsync();
        var question = new { sub = Guid.NewGuid(), permissao = "pedidos.ler" };

        for (var attempt = 0; attempt < 2; attempt++)
        {
            using var allowed = await oidc.AskAsync(Basic(resource), question, "203.0.113.7");
            Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
        }

        using var refused = await oidc.AskAsync(Basic(resource), question, "203.0.113.7");

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.True(refused.Headers.CacheControl?.NoStore);
    }

    [Fact]
    public async Task ServiceQuotas_OfDecisionIntrospectionAndRevocation_AreIndependent()
    {
        const string Address = "203.0.113.9";
        await using var oidc = await StartAsync(new() { ["RateLimits:ServiceRequestsPerMinutePerAddress"] = "1" });
        var resource = await oidc.RegisterResourceAsync();
        var question = new { sub = Guid.NewGuid(), permissao = "pedidos.ler" };
        string[] routes = [DecisionPath, OidcKeyHarness.IntrospectionPath, OidcKeyHarness.RevocationPath];
        var first = new List<HttpStatusCode>();
        var second = new List<HttpStatusCode>();

        foreach (var statuses in new[] { first, second })
        {
            foreach (var route in routes)
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, route)
                {
                    Content = route == DecisionPath
                        ? JsonContent.Create(question)
                        : new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = "x" })
                };
                request.Headers.Authorization = Basic(resource);
                request.Headers.Add(RegistrationHost.RemoteAddressHeader, Address);
                using var response = await oidc.Host.Client.SendAsync(request, TestContext.Current.CancellationToken);
                statuses.Add(response.StatusCode);
                Assert.True(response.Headers.CacheControl?.NoStore);
            }
        }

        Assert.DoesNotContain(HttpStatusCode.TooManyRequests, first);
        Assert.All(second, status => Assert.Equal(HttpStatusCode.TooManyRequests, status));
    }

    [Fact]
    public async Task Decision_OverTheConcurrencyLimit_IsRefusedWithoutAnAnswer()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();
        var gate = oidc.Host.Services.GetRequiredService<AccessDecisionGate>();

        for (var slot = 0; slot < AccessDecisionGate.ConcurrentDecisions; slot++)
        {
            Assert.True(gate.TryEnter());
        }

        using var response = await oidc.AskAsync(
            Basic(resource), new { sub = Guid.NewGuid(), permissao = "pedidos.ler" });

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
    }

    [Fact]
    public async Task ReadFailure_GrantsNothing()
    {
        await using var oidc = await StartAsync();
        var scenario = await oidc.ArrangeAsync();
        var tokens = await oidc.LoginWithScopeAsync(scenario.Client);
        await using var context = database.CreateAdministrativeContext();
        var (_, person) = await context.PersonAsync(oidc.Email);
        await SetPermissionAsync("DENY SELECT ON auth.ApplicationRoleAssignments");

        try
        {
            using var decision = await oidc.AskAsync(
                Basic(scenario.Resource), new { sub = person, permissao = "pedidos.ler" });
            var (status, raw) = await oidc.PostTokenAsync(
                OidcKeyHarness.IntrospectionPath, scenario.Resource, tokens.Text("access_token"));
            var (userInfoStatus, userInfo) = await oidc.UserInfoAsync(tokens.Text("access_token"));

            Assert.Equal(HttpStatusCode.ServiceUnavailable, decision.StatusCode);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
            Assert.Contains("temporarily_unavailable", raw, StringComparison.Ordinal);
            Assert.DoesNotContain("pedidos.ler", raw, StringComparison.Ordinal);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, userInfoStatus);
            Assert.Equal("temporarily_unavailable", userInfo.Text("error"));
            Assert.Empty(userInfo.Names("permissions"));
        }
        finally
        {
            await SetPermissionAsync("REVOKE SELECT ON auth.ApplicationRoleAssignments");
        }
    }

    private Task<OidcHarness> StartAsync(Dictionary<string, string>? settings = null) =>
        OidcHarness.StartAsync(database.ApplicationConnectionString, settings);

    private static async Task<double[]> MedianTimesAsync(
        OidcHarness oidc,
        AuthenticationHeaderValue authorization,
        object[] questions)
    {
        const int Rounds = 21;
        var times = questions.Select(_ => new double[Rounds]).ToArray();

        for (var round = 0; round < Rounds; round++)
        {
            for (var index = 0; index < questions.Length; index++)
            {
                var started = Stopwatch.GetTimestamp();
                using var response = await oidc.AskAsync(authorization, questions[index]);
                times[index][round] = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            }
        }

        return [.. times.Select(samples => samples.Order().ElementAt(Rounds / 2))];
    }

    private static AccessAuditEvent Event(Guid applicationId, DateTimeOffset occurredAt) => new(
        Guid.CreateVersion7(),
        occurredAt,
        AccessAuditAction.RoleCreated,
        AccessAuditResult.Applied,
        Guid.CreateVersion7(),
        applicationId);

    private async Task<int> RemoveMembershipAsync(Guid accountId)
    {
        var cancellation = TestContext.Current.CancellationToken;
        await using var context = database.CreateAdministrativeContext();
        await context.ApplicationRoleAssignments
            .Where(assignment => assignment.AccountId == accountId)
            .ExecuteDeleteAsync(cancellation);

        return await context.Memberships
            .Where(membership => membership.AccountId == accountId)
            .ExecuteDeleteAsync(cancellation);
    }

    private async Task<Guid> ApplicationIdAsync(string clientId)
    {
        await using var context = database.CreateAdministrativeContext();

        return await context.Database
            .SqlQuery<Guid>($"SELECT Id AS Value FROM auth.OpenIddictApplications WHERE ClientId = {clientId}")
            .SingleAsync(TestContext.Current.CancellationToken);
    }

    private async Task<AccessAuditAction[]> AuditAsync(string clientId)
    {
        var applicationId = await ApplicationIdAsync(clientId);
        await using var context = database.CreateAdministrativeContext();

        return await context.AccessAuditEvents
            .Where(audit => audit.ApplicationId == applicationId)
            .OrderBy(audit => audit.OccurredAt)
            .Select(audit => audit.Action)
            .ToArrayAsync(TestContext.Current.CancellationToken);
    }

    private async Task SetPermissionAsync(string statement)
    {
        await using var context = database.CreateAdministrativeContext();
        var command = string.Concat(statement, " TO [", database.LoginName, "]");
        await context.Database.ExecuteSqlRawAsync(command, TestContext.Current.CancellationToken);
    }
}
