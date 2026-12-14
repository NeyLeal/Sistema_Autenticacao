using Identity.Domain.AccessControl;

namespace Identity.Application.AccessControl;

public sealed record AccessQuestion(string? Subject, string? Permission, string? Organization)
{
    public override string ToString() => nameof(AccessQuestion);
}

public enum AccessAnswer
{
    Invalid,
    Denied,
    Permitted
}

public sealed class DecideAccess(IAccessStore store, TimeProvider clock)
{
    public const int MaximumSubjectLength = 100;

    private const int OrganizationLength = 36;

    public async Task<AccessAnswer> HandleAsync(
        Guid applicationId,
        AccessQuestion question,
        CancellationToken cancellationToken)
    {
        if (question.Subject is not { Length: > 0 and <= MaximumSubjectLength } subject
            || !subject.All(character => character is > ' ' and <= '~')
            || !AccessName.IsValid(question.Permission))
        {
            return AccessAnswer.Invalid;
        }

        Guid? organizationId = null;

        if (question.Organization is not null)
        {
            if (question.Organization.Length != OrganizationLength
                || !Guid.TryParseExact(question.Organization, "D", out var parsed))
            {
                return AccessAnswer.Invalid;
            }

            organizationId = parsed;
        }

        var personId = Guid.TryParseExact(subject, "D", out var person) ? person : Guid.Empty;
        var permitted = await store.IsPermittedAsync(
            applicationId,
            subject,
            personId,
            question.Permission!,
            organizationId,
            clock.GetUtcNow(),
            cancellationToken);

        return permitted ? AccessAnswer.Permitted : AccessAnswer.Denied;
    }
}
