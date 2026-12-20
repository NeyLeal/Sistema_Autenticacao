namespace Identity.Api.Limits;

internal sealed class AnonymousRequestLimit;

internal sealed class MfaRequestLimit;

internal enum ServiceRoute
{
    Revocation,
    Introspection,
    Decision
}

internal sealed record ServiceRequestLimit(ServiceRoute Route);
