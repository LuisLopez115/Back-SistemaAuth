namespace AuthApi.Models;


using MailKit.Net.Smtp;
using MimeKit;


public interface IEmailService
{
    Task SendEmailAsync(string to, string subject, string body);
}

public class EmailService : IEmailService
{
    private readonly IConfiguration _config;

    public EmailService(IConfiguration config)
    {
        _config = config ?? throw new ArgumentNullException(nameof(config));

        Console.WriteLine("Email From: " + _config["Email:From"]);
        Console.WriteLine("Email Smtp: " + _config["Email:Smtp"]);
        Console.WriteLine("Email Password: " + (_config["Email:Password"] != null ? "OK" : "NULL"));
    }

    public async Task SendEmailAsync(string to, string subject, string body)
    {
        var from = _config["Email:From"];
        var smtp = _config["Email:Smtp"];
        var password = _config["Email:Password"];

        if (string.IsNullOrEmpty(from) || string.IsNullOrEmpty(smtp) || string.IsNullOrEmpty(password))
            throw new Exception("Faltan datos de configuración del correo en appsettings.json");

        var message = new MimeMessage();
        message.From.Add(new MailboxAddress("Tu App", from));
        message.To.Add(MailboxAddress.Parse(to));
        message.Subject = subject;
        message.Body = new TextPart("html") { Text = body };

        using var client = new SmtpClient();
        await client.ConnectAsync(smtp, 587, false);
        await client.AuthenticateAsync(from, password);
        await client.SendAsync(message);
        await client.DisconnectAsync(true);
    }
}

