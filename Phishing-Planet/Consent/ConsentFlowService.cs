using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Phishing_Planet.Options;
using Phishing_Planet.Services;

namespace Phishing_Planet.Consent;

public sealed class ConsentFlowService(
    IOptions<ConsentOptions> consentOptions,
    IOptions<MailWatcherOptions> watcherOptions,
    IConsentStore store,
    IConsentEmailComposer composer,
    IMailSenderService mailSender,
    ILogger<ConsentFlowService> logger)
    : IConsentFlowService
{
    private readonly ConsentOptions _consent = consentOptions.Value;
    private readonly MailWatcherOptions _watcher = watcherOptions.Value;

    public async Task<ConsentDecision> CheckSenderAsync(
        string senderAddress,
        CancellationToken cancellationToken = default)
    {
        var address = Normalize(senderAddress);

        if (!_consent.Enabled || address.Length == 0 || IsExempt(address))
            return ConsentDecision.Allowed;

        var record = await store.FindAsync(address, cancellationToken).ConfigureAwait(false);

        if (record is not null)
        {
            switch (record.Status)
            {
                case ConsentStatus.Accepted when record.ConsentVersion == _consent.ConsentVersion:
                    return ConsentDecision.Allowed;

                case ConsentStatus.Declined:
                case ConsentStatus.Revoked:
                    return ConsentDecision.Suppressed;

                case ConsentStatus.Pending when IsWithinCooldown(record.UpdatedAt):
                    return ConsentDecision.Suppressed;
            }
        }
        
        var email = composer.CreateRequest();
        await mailSender
            .SendEmailAsync(address, email.Subject, email.PlainText, email.Html, cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        await store
            .SaveAsync(
                new ConsentRecord(address, ConsentStatus.Pending, _consent.ConsentVersion, DateTimeOffset.UtcNow),
                cancellationToken)
            .ConfigureAwait(false);

        logger.LogInformation("Consent request sent to a first-time sender.");

        return ConsentDecision.ConsentRequested;
    }

    public async Task HandleCommandAsync(
        string senderAddress,
        ConsentCommand command,
        CancellationToken cancellationToken = default)
    {
        var address = Normalize(senderAddress);
        if (address.Length == 0)
            throw new ArgumentException("A sender address is required.", nameof(senderAddress));

        var (status, email) = command switch
        {
            ConsentCommand.Accept => (ConsentStatus.Accepted, composer.CreateAcceptance()),
            ConsentCommand.Decline => (ConsentStatus.Declined, composer.CreateDecline()),
            ConsentCommand.Revoke => (ConsentStatus.Revoked, composer.CreateRevocation()),
            _ => throw new ArgumentOutOfRangeException(nameof(command), command, "Unknown consent command.")
        };

        await store
            .SaveAsync(
                new ConsentRecord(address, status, _consent.ConsentVersion, DateTimeOffset.UtcNow),
                cancellationToken)
            .ConfigureAwait(false);

        await mailSender
            .SendEmailAsync(address, email.Subject, email.PlainText, email.Html, cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        logger.LogInformation("Consent decision recorded: {Status}.", status);
    }

    private static string Normalize(string? address) =>
        (address ?? string.Empty).Trim().ToLowerInvariant();

    private bool IsExempt(string address) =>
        string.Equals(address, Normalize(_watcher.Username), StringComparison.Ordinal);

    private bool IsWithinCooldown(DateTimeOffset updatedAt) =>
        DateTimeOffset.UtcNow - updatedAt < TimeSpan.FromHours(Math.Max(1, _consent.RequestCooldownHours));
}
