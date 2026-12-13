namespace Identity.Contracts.Sessions;

public sealed record SessionResponse(string Email, bool Administrador)
{
    public override string ToString() => nameof(SessionResponse);
}
