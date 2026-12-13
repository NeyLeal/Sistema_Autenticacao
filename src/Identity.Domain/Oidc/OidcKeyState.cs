namespace Identity.Domain.Oidc;

public sealed class OidcKeyState
{
    public const int SingletonId = 1;

    private OidcKeyState()
    {
    }

    public OidcKeyState(int generation)
    {
        Id = SingletonId;
        Generation = generation;
    }

    public int Id { get; private set; }

    public int Generation { get; private set; }
}
