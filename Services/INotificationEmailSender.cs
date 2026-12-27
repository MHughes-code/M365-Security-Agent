namespace SecurityAgent.Services;

public interface INotificationEmailSender
{
    Task<bool> SendNotificationAsync(string subject, string htmlBody, string recipientsCsv, CancellationToken ct);
}
