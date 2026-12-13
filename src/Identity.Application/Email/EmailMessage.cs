namespace Identity.Application.Email;

public sealed record EmailMessage(string Recipient, string Subject, string Body)
{
    public override string ToString() => nameof(EmailMessage);
}
