namespace Identity.Domain.Mfa;

public sealed class AccountRecoveryCode
{
    private AccountRecoveryCode()
    {
        CodeHash = [];
    }

    public AccountRecoveryCode(Guid accountId, byte[] codeHash)
    {
        AccountId = accountId;
        CodeHash = codeHash;
    }

    public Guid AccountId { get; private set; }

    public byte[] CodeHash { get; private set; }
}
