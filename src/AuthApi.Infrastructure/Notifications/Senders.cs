using System.Net.Http.Headers;
using System.Text;
using AuthApi.Application.Abstractions;
using AuthApi.Application.Options;
using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using MimeKit;

namespace AuthApi.Infrastructure.Notifications;

public sealed class SmtpEmailSender(IOptions<NotificationsOptions> options) : IEmailSender
{
    private readonly EmailOptions _options = options.Value.Email;

    public async Task SendAsync(string to, string subject, string body, CancellationToken ct = default)
    {
        var message = new MimeMessage();
        message.From.Add(MailboxAddress.Parse(_options.From));
        message.To.Add(MailboxAddress.Parse(to));
        message.Subject = subject;
        message.Body = new TextPart("plain") { Text = body };

        using var client = new SmtpClient();
        await client.ConnectAsync(_options.Host, _options.Port,
            _options.UseStartTls ? SecureSocketOptions.StartTls : SecureSocketOptions.None, ct);
        if (!string.IsNullOrEmpty(_options.Username))
            await client.AuthenticateAsync(_options.Username, _options.Password ?? string.Empty, ct);
        await client.SendAsync(message, ct);
        await client.DisconnectAsync(true, ct);
    }
}

/// <summary>Solo desarrollo: escribe el mensaje (incluye OTPs) en el log.</summary>
public sealed class LoggingEmailSender(ILogger<LoggingEmailSender> logger) : IEmailSender
{
    public Task SendAsync(string to, string subject, string body, CancellationToken ct = default)
    {
        logger.LogWarning("[DEV EMAIL] To={To} Subject={Subject} Body={Body}", to, subject, body);
        return Task.CompletedTask;
    }
}

public sealed class TwilioSmsSender(HttpClient http, IOptions<NotificationsOptions> options) : ISmsSender
{
    private readonly SmsOptions _options = options.Value.Sms;

    public async Task SendAsync(string to, string message, CancellationToken ct = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post,
            $"https://api.twilio.com/2010-04-01/Accounts/{Uri.EscapeDataString(_options.AccountSid)}/Messages.json")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["To"] = to,
                ["From"] = _options.FromNumber,
                ["Body"] = message
            })
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Basic",
            Convert.ToBase64String(Encoding.UTF8.GetBytes($"{_options.AccountSid}:{_options.AuthToken}")));

        using var response = await http.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
    }
}

/// <summary>Solo desarrollo: escribe el SMS (incluye OTPs) en el log.</summary>
public sealed class LoggingSmsSender(ILogger<LoggingSmsSender> logger) : ISmsSender
{
    public Task SendAsync(string to, string message, CancellationToken ct = default)
    {
        logger.LogWarning("[DEV SMS] To={To} Message={Message}", to, message);
        return Task.CompletedTask;
    }
}
