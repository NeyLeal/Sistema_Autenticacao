namespace Identity.Application.Registrations;

public interface IRegistrationInbox
{
    bool TryEnqueue(string email);
}
