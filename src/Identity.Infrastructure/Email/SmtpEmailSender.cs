using Identity.Application.Email;
using MailKit.Net.Smtp;
using Microsoft.Extensions.Options;
using MimeKit;

namespace Identity.Infrastructure.Email;

public sealed class SmtpEmailSender(IOptions<SmtpOptions> options) : IEmailSender
{
    public async Task SendAsync(EmailMessage message, CancellationToken cancellationToken)
    {
        var settings = options.Value;

        try
        {
            using var mail = Compose(settings.Sender!, message);
            using var client = new SmtpClient { Timeout = settings.TimeoutMilliseconds };
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(settings.TimeoutMilliseconds);

            await client.ConnectAsync(settings.Host!, settings.Port, settings.Security, deadline.Token);

            if (!string.IsNullOrEmpty(settings.UserName))
            {
                await client.AuthenticateAsync(settings.UserName, settings.Password ?? string.Empty, deadline.Token);
            }

            await client.SendAsync(new SmtpSendRequest(mail), deadline.Token);
            await client.DisconnectAsync(quit: true, deadline.Token);
        }
        catch (SmtpCommandException exception)
        {
            throw new EmailDeliveryException(exception.GetType().Name, (int)exception.StatusCode);
        }
        catch (Exception exception) when (!cancellationToken.IsCancellationRequested)
        {
            throw new EmailDeliveryException(exception.GetType().Name, statusCode: null);
        }
    }

    public static MimeMessage Compose(string sender, EmailMessage message)
    {
        var mail = new MimeMessage();
        mail.From.Add(new MailboxAddress(string.Empty, sender));
        mail.To.Add(new MailboxAddress(string.Empty, message.Recipient));
        mail.Subject = message.Subject;
        mail.Body = new TextPart("plain") { Text = message.Body };

        return mail;
    }
}
