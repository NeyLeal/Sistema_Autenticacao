namespace Identity.Infrastructure.Passwords;

public sealed class CommonPasswords
{
    public const string ResourceName = "Identity.Infrastructure.Passwords.common-passwords.txt";

    private readonly HashSet<string> _entries = Load();

    public bool Contains(string normalized) =>
        _entries.Contains(normalized) || _entries.Contains(WithoutTrailingNonLetters(normalized));

    private static string WithoutTrailingNonLetters(string text)
    {
        var length = text.Length;

        while (length > 0 && !char.IsLetter(text[length - 1]))
        {
            length--;
        }

        return text[..length];
    }

    private static HashSet<string> Load()
    {
        using var stream = typeof(CommonPasswords).Assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException($"Recurso ausente: {ResourceName}");
        using var reader = new StreamReader(stream);
        var entries = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        while (reader.ReadLine() is { } line)
        {
            if (line.Length > 0)
            {
                entries.Add(line);
            }
        }

        return entries;
    }
}
