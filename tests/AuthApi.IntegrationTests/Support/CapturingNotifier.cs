using System.Text.RegularExpressions;
using AuthApi.Application.Abstractions;

namespace AuthApi.IntegrationTests.Support;

public sealed record SentMessage(string To, string Subject, string Body);

/// <summary>Reemplaza email/SMS: captura los mensajes para poder leer OTPs y enlaces en los tests.</summary>
public sealed class CapturingNotifier : IEmailSender, ISmsSender
{
    private readonly List<SentMessage> _emails = [];
    private readonly List<SentMessage> _sms = [];
    private readonly object _gate = new();

    public IReadOnlyList<SentMessage> Emails { get { lock (_gate) return _emails.ToArray(); } }
    public IReadOnlyList<SentMessage> Sms { get { lock (_gate) return _sms.ToArray(); } }

    Task IEmailSender.SendAsync(string to, string subject, string body, CancellationToken ct)
    {
        lock (_gate) _emails.Add(new SentMessage(to, subject, body));
        return Task.CompletedTask;
    }

    Task ISmsSender.SendAsync(string to, string message, CancellationToken ct)
    {
        lock (_gate) _sms.Add(new SentMessage(to, string.Empty, message));
        return Task.CompletedTask;
    }

    public string LastOtpFor(string destination)
    {
        var message = Emails.Concat(Sms).Last(m => m.To.Equals(destination, StringComparison.OrdinalIgnoreCase));
        return Regex.Match(message.Body, @"\b(\d{6})\b").Groups[1].Value;
    }

    public string LastResetTokenFor(string email)
    {
        var message = Emails.Last(m => m.To.Equals(email, StringComparison.OrdinalIgnoreCase));
        return Uri.UnescapeDataString(Regex.Match(message.Body, @"token=([^\s]+)").Groups[1].Value);
    }
}
