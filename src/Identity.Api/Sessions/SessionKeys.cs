using Microsoft.AspNetCore.DataProtection;

namespace Identity.Api.Sessions;

internal static class SessionKeys
{
    public const string PathSetting = "DataProtection:KeysPath";

    private const string ApplicationName = "sistema-autenticacao";
    private const string DefaultFolder = "SistemaAutenticacao";
    private const string KeysFolder = "data-protection-keys";
    private const string RepositoryMarker = ".git";

    public static IServiceCollection AddSessionKeys(
        this IServiceCollection services,
        IConfiguration configuration,
        IHostEnvironment environment)
    {
        var directory = Resolve(configuration[PathSetting], environment.ContentRootPath);
        var protection = services.AddDataProtection()
            .SetApplicationName(ApplicationName)
            .PersistKeysToFileSystem(directory);

        if (OperatingSystem.IsWindows())
        {
            protection.ProtectKeysWithDpapi();
        }

        return services;
    }

    private static DirectoryInfo Resolve(string? configured, string contentRoot)
    {
        var path = string.IsNullOrWhiteSpace(configured) ? DefaultPath() : configured;

        if (!Path.IsPathFullyQualified(path) || IsInsideApplicationOrRepository(Path.GetFullPath(path), contentRoot))
        {
            throw new InvalidOperationException(
                $"Configuração inválida: {PathSetting} precisa ser um caminho absoluto fora da aplicação e do repositório.");
        }

        return new DirectoryInfo(Path.GetFullPath(path));
    }

    private static string DefaultPath()
    {
        var local = Environment.GetFolderPath(
            Environment.SpecialFolder.LocalApplicationData,
            Environment.SpecialFolderOption.DoNotVerify);

        return local.Length == 0 ? string.Empty : Path.Combine(local, DefaultFolder, KeysFolder);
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
