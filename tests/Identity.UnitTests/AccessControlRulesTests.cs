using Identity.Application.AccessControl;
using Identity.Domain.AccessControl;

namespace Identity.UnitTests;

public sealed class AccessControlRulesTests
{
    private const string Subject = "019375a0-0000-7000-8000-00000000000a";

    [Theory]
    [InlineData("pedidos.ler", true)]
    [InlineData("ab", true)]
    [InlineData("gestor_de-pedidos:v2", true)]
    [InlineData("a", false)]
    [InlineData("1pedidos", false)]
    [InlineData("Pedidos", false)]
    [InlineData("pedidos ler", false)]
    [InlineData("pedidós", false)]
    [InlineData("pedidos'--", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void AccessName_AcceptsOnlyCanonicalNames(string? name, bool expected) =>
        Assert.Equal(expected, AccessName.IsValid(name));

    [Fact]
    public void AccessName_LimitsTheLength()
    {
        Assert.True(AccessName.IsValid(new string('a', AccessName.MaximumLength)));
        Assert.False(AccessName.IsValid(new string('a', AccessName.MaximumLength + 1)));
    }

    [Theory]
    [InlineData(null, "pedidos.ler", null)]
    [InlineData("", "pedidos.ler", null)]
    [InlineData("com espaco", "pedidos.ler", null)]
    [InlineData(Subject, null, null)]
    [InlineData(Subject, "Invalida", null)]
    [InlineData(Subject, "pedidos.ler", "nao-e-guid")]
    [InlineData(Subject, "pedidos.ler", "")]
    public async Task Decision_RefusesInvalidInputBeforeQuerying(
        string? subject,
        string? permission,
        string? organization)
    {
        var store = new FakeAccessStore(permitted: true);

        var answer = await DecideAsync(store, new AccessQuestion(subject, permission, organization));

        Assert.Equal(AccessAnswer.Invalid, answer);
        Assert.Equal(0, store.Queries);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, true)]
    public async Task Decision_PermitsOnlyWhatTheStoreGrants(bool granted, bool expected)
    {
        var store = new FakeAccessStore(granted);

        var answer = await DecideAsync(store, new AccessQuestion(Subject, "pedidos.ler", null));

        Assert.Equal(expected ? AccessAnswer.Permitted : AccessAnswer.Denied, answer);
    }

    [Fact]
    public async Task Decision_OfSubjectThatIsNotAPerson_FollowsTheSameQueryWithNobody()
    {
        var store = new FakeAccessStore(permitted: false);

        var answer = await DecideAsync(store, new AccessQuestion("svc-pedidos", "pedidos.ler", null));

        Assert.Equal(AccessAnswer.Denied, answer);
        Assert.Equal(Guid.Empty, store.AskedPerson);
    }

    [Fact]
    public async Task Decision_SendsTheSubjectAsReceivedSoTheStoreCanRefuseAmbiguousIdentifiers()
    {
        var store = new FakeAccessStore(permitted: false);
        var subject = Subject.ToUpperInvariant();

        await DecideAsync(store, new AccessQuestion(subject, "pedidos.ler", null));

        Assert.Equal(subject, store.AskedSubject);
        Assert.Equal(Guid.Parse(Subject), store.AskedPerson);
    }

    [Fact]
    public async Task Management_RefusesInvalidNamesAndUnknownResources()
    {
        var manage = new ManageAccess(new FakeAccessStore(permitted: false), TimeProvider.System);
        var cancellation = TestContext.Current.CancellationToken;

        Assert.Equal(AccessStatus.InvalidName, await manage.CreateRoleAsync("api", "Gestor", cancellation));
        Assert.Equal(
            AccessStatus.InvalidName,
            await manage.IncludePermissionAsync("api", "gestor", "x y", cancellation));
        Assert.Equal(
            AccessStatus.UnknownResource,
            await manage.CreatePermissionAsync("api", "pedidos.ler", cancellation));
    }

    [Fact]
    public async Task Management_RefusesInvalidEmail()
    {
        var store = new FakeAccessStore(permitted: false) { Resource = Guid.NewGuid() };
        var manage = new ManageAccess(store, TimeProvider.System);

        var status = await manage.AssignRoleAsync(
            "api", "gestor", "   ", null, TestContext.Current.CancellationToken);

        Assert.Equal(AccessStatus.InvalidEmail, status);
    }

    private static Task<AccessAnswer> DecideAsync(FakeAccessStore store, AccessQuestion question) =>
        new DecideAccess(store, TimeProvider.System).HandleAsync(
            Guid.NewGuid(), question, TestContext.Current.CancellationToken);

    private sealed class FakeAccessStore(bool permitted) : IAccessStore
    {
        public Guid? Resource { get; init; }

        public int Queries { get; private set; }

        public Guid? AskedPerson { get; private set; }

        public string? AskedSubject { get; private set; }

        public Task<bool> IsPermittedAsync(
            Guid applicationId,
            string subject,
            Guid personId,
            string permission,
            Guid? organizationId,
            DateTimeOffset now,
            CancellationToken cancellationToken)
        {
            Queries++;
            AskedSubject = subject;
            AskedPerson = personId;
            return Task.FromResult(permitted);
        }

        public Task<Guid?> FindResourceAsync(string clientId, CancellationToken cancellationToken) =>
            Task.FromResult(Resource);

        public Task<AccessStatus> CreatePermissionAsync(
            Guid applicationId,
            string permission,
            AccessOperation operation,
            CancellationToken cancellationToken) => Unexpected<AccessStatus>();

        public Task<AccessStatus> CreateRoleAsync(
            Guid applicationId,
            string role,
            AccessOperation operation,
            CancellationToken cancellationToken) => Unexpected<AccessStatus>();

        public Task<AccessStatus> IncludePermissionAsync(
            Guid applicationId,
            string role,
            string permission,
            AccessOperation operation,
            CancellationToken cancellationToken) => Unexpected<AccessStatus>();

        public Task<AccessStatus> ExcludePermissionAsync(
            Guid applicationId,
            string role,
            string permission,
            AccessOperation operation,
            CancellationToken cancellationToken) => Unexpected<AccessStatus>();

        public Task<AccessMemberLookup> FindMemberAsync(
            string email,
            Guid? organizationId,
            CancellationToken cancellationToken) => Unexpected<AccessMemberLookup>();

        public Task<AccessStatus> AssignRoleAsync(
            Guid applicationId,
            string role,
            AccessMember member,
            AccessOperation operation,
            CancellationToken cancellationToken) => Unexpected<AccessStatus>();

        public Task<AccessStatus> RemoveRoleAsync(
            Guid applicationId,
            string role,
            AccessMember member,
            AccessOperation operation,
            CancellationToken cancellationToken) => Unexpected<AccessStatus>();

        public Task<AccessCatalog> ListAsync(
            Guid applicationId,
            AccessMember? member,
            CancellationToken cancellationToken) => Unexpected<AccessCatalog>();

        public Task<AccessStatus> SetRolesScopeAsync(
            string clientId,
            bool allowed,
            AccessOperation operation,
            CancellationToken cancellationToken) => Unexpected<AccessStatus>();

        public Task<AccessGrants> FindGrantsAsync(
            Guid applicationId,
            Guid personId,
            DateTimeOffset now,
            CancellationToken cancellationToken) => Unexpected<AccessGrants>();

        public Task DeleteExpiredAuditAsync(CancellationToken cancellationToken) =>
            Unexpected<bool>();

        private static Task<T> Unexpected<T>() => throw new InvalidOperationException("Chamada inesperada.");
    }
}
