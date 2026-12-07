using System.Security.Cryptography;
using System.Text;
using Identity.Application.Limits;
using Identity.Domain.Registrations;

namespace Identity.Application.Registrations;

public sealed class RecipientLimit(BoundedWindowCounter counter)
{
    public bool TryAcquire(string email) => counter.TryAcquire(
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(PendingRegistration.Normalize(email)))));
}
