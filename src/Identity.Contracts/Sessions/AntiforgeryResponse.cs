namespace Identity.Contracts.Sessions;

public sealed record AntiforgeryResponse(string Token)
{
    public override string ToString() => nameof(AntiforgeryResponse);
}
