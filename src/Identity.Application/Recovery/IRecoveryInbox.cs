namespace Identity.Application.Recovery;

public enum RecoveryMailKind
{
    ResetLink,
    PasswordChanged
}

public sealed record RecoveryMail(RecoveryMailKind Kind, string Email)
{
    public override string ToString() => Kind.ToString();
}

public interface IRecoveryInbox
{
    bool TryEnqueue(RecoveryMail mail);
}
