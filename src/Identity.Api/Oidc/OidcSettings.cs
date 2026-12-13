using System.Security.Cryptography.X509Certificates;
using Identity.Infrastructure.Oidc;

namespace Identity.Api.Oidc;

internal sealed class OidcSettings
{
    public const string Section = "Oidc";
    public const string IssuerSetting = "Oidc:Issuer";
    public const string SigningSection = "Oidc:SigningCertificate";
    public const string EncryptionSection = "Oidc:EncryptionCertificate";
    public const string MasterKeySetting = "Oidc:MasterKey";
    public const string DevelopmentIssuer = "https://localhost:5443";

    private const string RepositoryMarker = ".git";

    private OidcSettings(Uri issuer, byte[]? masterKey, X509Certificate2? signing, X509Certificate2? encryption)
    {
        MasterKey = masterKey;
        Issuer = issuer;
        Signing = signing;
        Encryption = encryption;
    }

    public Uri Issuer { get; }

    public byte[]? MasterKey { get; }

    public X509Certificate2? Signing { get; }

    public X509Certificate2? Encryption { get; }

    public static OidcSettings Read(IConfiguration configuration, IHostEnvironment environment)
    {
        var development = environment.IsDevelopment();
        var configured = configuration[IssuerSetting];

        if (string.IsNullOrWhiteSpace(configured))
        {
            if (!development)
            {
                throw new InvalidOperationException($"Configuração obrigatória ausente: {IssuerSetting}");
            }

            configured = DevelopmentIssuer;
        }

        var issuer = ParseIssuer(configured);
        var masterKey = ReadMasterKey(configuration);
        var signingSection = configuration.GetSection(SigningSection);
        var encryptionSection = configuration.GetSection(EncryptionSection);
        var optional = development
            || (masterKey is not null && !IsConfigured(signingSection) && !IsConfigured(encryptionSection));
        var signing = LoadCertificate(signingSection, environment, optional);
        var encryption = LoadCertificate(encryptionSection, environment, optional);

        return new OidcSettings(issuer, masterKey, signing, encryption);
    }

    private static bool IsConfigured(IConfigurationSection section) =>
        !string.IsNullOrWhiteSpace(section["Path"]) || !string.IsNullOrWhiteSpace(section["Thumbprint"]);

    private static byte[]? ReadMasterKey(IConfiguration configuration)
    {
        var configured = configuration[MasterKeySetting];

        if (string.IsNullOrWhiteSpace(configured))
        {
            return null;
        }

        var key = new byte[OidcKeyProtector.MasterKeyBytes + 1];

        return Convert.TryFromBase64String(configured, key, out var written) && written == OidcKeyProtector.MasterKeyBytes
            ? key[..written]
            : throw new InvalidOperationException(
                $"Configuração inválida: {MasterKeySetting} precisa ter {OidcKeyProtector.MasterKeyBytes} bytes em base64.");
    }

    private static Uri ParseIssuer(string value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var issuer)
            || issuer.Scheme != Uri.UriSchemeHttps
            || issuer.Query.Length > 0
            || issuer.Fragment.Length > 0
            || issuer.UserInfo.Length > 0
            || value.Any(char.IsWhiteSpace))
        {
            throw new InvalidOperationException(
                $"Configuração inválida: {IssuerSetting} precisa ser uma URL https absoluta sem consulta nem fragmento.");
        }

        return issuer;
    }

    private static X509Certificate2? LoadCertificate(
        IConfigurationSection section,
        IHostEnvironment environment,
        bool optional)
    {
        var path = section["Path"];
        var thumbprint = section["Thumbprint"];

        if (string.IsNullOrWhiteSpace(path) && string.IsNullOrWhiteSpace(thumbprint))
        {
            return optional
                ? null
                : throw new InvalidOperationException(
                    $"Configuração obrigatória ausente: {section.Path}:Path ou {section.Path}:Thumbprint");
        }

        if (!string.IsNullOrWhiteSpace(path))
        {
            return LoadFile(section, path, environment.ContentRootPath);
        }

        return LoadFromStore(section.Path, thumbprint!);
    }

    private static X509Certificate2 LoadFile(IConfigurationSection section, string path, string contentRoot)
    {
        if (!Path.IsPathFullyQualified(path) || IsInsideApplicationOrRepository(Path.GetFullPath(path), contentRoot))
        {
            throw new InvalidOperationException(
                $"Configuração inválida: {section.Path}:Path precisa ser um caminho absoluto fora da aplicação e do repositório.");
        }

        try
        {
            return X509CertificateLoader.LoadPkcs12FromFile(
                Path.GetFullPath(path),
                section["Passphrase"],
                X509KeyStorageFlags.EphemeralKeySet);
        }
        catch (Exception exception) when (exception is IOException or System.Security.Cryptography.CryptographicException)
        {
            throw new InvalidOperationException($"Configuração inválida: {section.Path} não pôde ser carregado.");
        }
    }

    private static X509Certificate2 LoadFromStore(string name, string thumbprint)
    {
        foreach (var location in new[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine })
        {
            using var store = new X509Store(StoreName.My, location, OpenFlags.ReadOnly);
            var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: true);

            if (found.Count > 0)
            {
                return found[0];
            }
        }

        throw new InvalidOperationException($"Configuração inválida: certificado de {name}:Thumbprint não encontrado.");
    }

    private static bool IsInsideApplicationOrRepository(string path, string contentRoot)
    {
        var relative = Path.GetRelativePath(Path.GetFullPath(contentRoot), path);

        if (!Path.IsPathRooted(relative) && relative.Split(Path.DirectorySeparatorChar)[0] != "..")
        {
            return true;
        }

        for (var folder = new DirectoryInfo(path); folder is not null; folder = folder.Parent)
        {
            if (Path.Exists(Path.Combine(folder.FullName, RepositoryMarker)))
            {
                return true;
            }
        }

        return false;
    }
}
