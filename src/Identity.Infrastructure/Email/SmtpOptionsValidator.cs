using Identity.Domain.Accounts;
using MailKit.Security;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace Identity.Infrastructure.Email;

public sealed class SmtpOptionsValidator(IHostEnvironment environment) : IValidateOptions<SmtpOptions>
{
    public ValidateOptionsResult Validate(string? name, SmtpOptions options)
    {
        if (!environment.IsDevelopment()
            && options.Security is not (SecureSocketOptions.StartTls or SecureSocketOptions.SslOnConnect))
        {
            return ValidateOptionsResult.Fail(
                "Configuração inválida: Smtp:Security precisa ser StartTls ou SslOnConnect fora de Development.");
        }

        return EmailAddress.TryNormalizeDeliverable(options.Sender, out _)
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail("Configuração inválida: Smtp:Sender precisa ser um endereço de e-mail.");
    }
}
