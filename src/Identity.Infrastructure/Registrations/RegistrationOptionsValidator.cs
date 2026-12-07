using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace Identity.Infrastructure.Registrations;

public sealed class RegistrationOptionsValidator(IHostEnvironment environment) : IValidateOptions<RegistrationOptions>
{
    public ValidateOptionsResult Validate(string? name, RegistrationOptions options) =>
        IsOrigin(options.PublicOrigin, environment.IsDevelopment())
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(
                "Configuração inválida: Registration:PublicOrigin precisa ser uma origem HTTPS, sem caminho, query ou fragmento.");

    private static bool IsOrigin(string? value, bool allowPlainHttp) =>
        Uri.TryCreate(value, UriKind.Absolute, out var origin)
        && (origin.Scheme == Uri.UriSchemeHttps || (allowPlainHttp && origin.Scheme == Uri.UriSchemeHttp))
        && origin.Host.Length > 0
        && origin.UserInfo.Length == 0
        && origin.AbsolutePath == "/"
        && !value.Contains('?')
        && !value.Contains('#');
}
