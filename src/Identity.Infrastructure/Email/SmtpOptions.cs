using System.ComponentModel.DataAnnotations;
using MailKit.Security;

namespace Identity.Infrastructure.Email;

public sealed class SmtpOptions
{
    public const string Section = "Smtp";

    [Required]
    public string? Host { get; set; }

    [Range(1, 65535)]
    public int Port { get; set; } = 587;

    public SecureSocketOptions Security { get; set; } = SecureSocketOptions.StartTls;

    [Required]
    public string? Sender { get; set; }

    public string? UserName { get; set; }

    public string? Password { get; set; }

    [Range(100, 60_000)]
    public int TimeoutMilliseconds { get; set; } = 10_000;
}
