namespace Identity.Api.Limits;

internal sealed class AnonymousRequestLimit;

internal enum ServiceRoute
{
    Revocation,
    Introspection,
    Decision
}

internal sealed record ServiceRequestLimit(ServiceRoute Route);
