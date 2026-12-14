using Identity.Domain.AccessControl;
using Identity.Domain.Accounts;

namespace Identity.Application.AccessControl;

public sealed class ManageAccess(IAccessStore store, TimeProvider clock)
{
    public Task<AccessStatus> CreatePermissionAsync(
        string resource,
        string permission,
        CancellationToken cancellationToken) =>
        OnResourceAsync(
            resource,
            [permission],
            (applicationId, operation) =>
                store.CreatePermissionAsync(applicationId, permission, operation, cancellationToken),
            cancellationToken);

    public Task<AccessStatus> CreateRoleAsync(string resource, string role, CancellationToken cancellationToken) =>
        OnResourceAsync(
            resource,
            [role],
            (applicationId, operation) => store.CreateRoleAsync(applicationId, role, operation, cancellationToken),
            cancellationToken);

    public Task<AccessStatus> IncludePermissionAsync(
        string resource,
        string role,
        string permission,
        CancellationToken cancellationToken) =>
        OnResourceAsync(
            resource,
            [role, permission],
            (applicationId, operation) =>
                store.IncludePermissionAsync(applicationId, role, permission, operation, cancellationToken),
            cancellationToken);

    public Task<AccessStatus> ExcludePermissionAsync(
        string resource,
        string role,
        string permission,
        CancellationToken cancellationToken) =>
        OnResourceAsync(
            resource,
            [role, permission],
            (applicationId, operation) =>
                store.ExcludePermissionAsync(applicationId, role, permission, operation, cancellationToken),
            cancellationToken);

    public Task<AccessStatus> AssignRoleAsync(
        string resource,
        string role,
        string email,
        Guid? organizationId,
        CancellationToken cancellationToken) =>
        OnMemberAsync(
            resource,
            role,
            email,
            organizationId,
            (applicationId, member, operation) =>
                store.AssignRoleAsync(applicationId, role, member, operation, cancellationToken),
            cancellationToken);

    public Task<AccessStatus> RemoveRoleAsync(
        string resource,
        string role,
        string email,
        Guid? organizationId,
        CancellationToken cancellationToken) =>
        OnMemberAsync(
            resource,
            role,
            email,
            organizationId,
            (applicationId, member, operation) =>
                store.RemoveRoleAsync(applicationId, role, member, operation, cancellationToken),
            cancellationToken);

    public async Task<(AccessStatus Status, AccessCatalog? Catalog)> ListAsync(
        string resource,
        string? email,
        Guid? organizationId,
        CancellationToken cancellationToken)
    {
        if (await store.FindResourceAsync(resource, cancellationToken) is not { } applicationId)
        {
            return (AccessStatus.UnknownResource, null);
        }

        AccessMember? member = null;

        if (email is not null)
        {
            var lookup = await FindMemberAsync(email, organizationId, cancellationToken);

            if (lookup.Member is null)
            {
                return (lookup.Status, null);
            }

            member = lookup.Member;
        }

        return (AccessStatus.Unchanged, await store.ListAsync(applicationId, member, cancellationToken));
    }

    public Task<AccessStatus> SetRolesScopeAsync(
        string clientId,
        bool allowed,
        CancellationToken cancellationToken) =>
        store.SetRolesScopeAsync(clientId, allowed, NewOperation(), cancellationToken);

    private async Task<AccessStatus> OnResourceAsync(
        string resource,
        string[] names,
        Func<Guid, AccessOperation, Task<AccessStatus>> change,
        CancellationToken cancellationToken)
    {
        if (!names.All(AccessName.IsValid))
        {
            return AccessStatus.InvalidName;
        }

        return await store.FindResourceAsync(resource, cancellationToken) is { } applicationId
            ? await change(applicationId, NewOperation())
            : AccessStatus.UnknownResource;
    }

    private Task<AccessStatus> OnMemberAsync(
        string resource,
        string role,
        string email,
        Guid? organizationId,
        Func<Guid, AccessMember, AccessOperation, Task<AccessStatus>> change,
        CancellationToken cancellationToken) =>
        OnResourceAsync(
            resource,
            [role],
            async (applicationId, operation) =>
            {
                var lookup = await FindMemberAsync(email, organizationId, cancellationToken);

                return lookup.Member is null ? lookup.Status : await change(applicationId, lookup.Member, operation);
            },
            cancellationToken);

    private async Task<AccessMemberLookup> FindMemberAsync(
        string email,
        Guid? organizationId,
        CancellationToken cancellationToken) =>
        EmailAddress.TryNormalize(email, out var normalized)
            ? await store.FindMemberAsync(normalized, organizationId, cancellationToken)
            : new AccessMemberLookup(AccessStatus.InvalidEmail, null);

    private AccessOperation NewOperation() => new(Guid.CreateVersion7(), clock.GetUtcNow());
}
