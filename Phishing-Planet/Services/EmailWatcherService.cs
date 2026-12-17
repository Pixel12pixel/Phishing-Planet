using MailKit;
using MailKit.Net.Imap;
using MailKit.Search;
using MailKit.Security;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using MimeKit;
using Phishing_Planet.Consent;
using Phishing_Planet.Options;
using Phishing_Planet.Parsing;
using Phishing_Planet.Persistence;
using Phishing_Planet.Presentation;

namespace Phishing_Planet.Services;

public sealed class EmailWatcherService(
    IOptions<MailWatcherOptions> options,
    IEmailParser emailParser,
    IEmailPresenter presenter,
    IMailSenderService mailSender,
    IEmailDeletionService emailDeletionService,
    IProcessedMessageStore processedMessageStore,
    IConsentFlowService consentFlowService,
    ILogger<EmailWatcherService> logger)
    : BackgroundService
{
    private readonly MailWatcherOptions _options = options.Value;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        presenter.ShowInfo(
            $"Connecting to {_options.Host}:{_options.Port} as {_options.Username}…");

        var secure = _options.UseTls
            ? SecureSocketOptions.StartTls
            : SecureSocketOptions.None;

        var firstPass = true;

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                using var client = new ImapClient();
                await client.ConnectAsync(_options.Host, _options.Port, secure, stoppingToken);
                await client.AuthenticateAsync(_options.Username, _options.Password, stoppingToken);
                await client.Inbox.OpenAsync(FolderAccess.ReadWrite, stoppingToken);

                var folder = client.Inbox;
                var mailboxKey = new ProcessedMailboxKey(
                    _options.Host,
                    _options.Port,
                    _options.Username,
                    folder.FullName,
                    folder.UidValidity);

                var processedUids = new HashSet<UniqueId>(
                    await processedMessageStore.LoadAsync(mailboxKey, stoppingToken));

                var uids = await folder.SearchAsync(SearchQuery.All, stoppingToken);
                
                var recordedCount = processedUids.Count;
                processedUids.IntersectWith(uids);
                if (processedUids.Count != recordedCount)
                    await processedMessageStore.SaveAsync(mailboxKey, processedUids, stoppingToken);

                foreach (var uid in uids)
                {
                    if (processedUids.Contains(uid))
                        continue;

                    MimeMessage? message = null;
                    try
                    {
                        message = await folder.GetMessageAsync(uid, stoppingToken);
                        
                        if (await HandleConsentAsync(folder, uid, message, stoppingToken))
                            continue;

                        var parsed = await emailParser.ParseAsync(message, stoppingToken);
                        presenter.ShowEmail(message);
                        presenter.ShowParsedEmail(parsed);

                        const string plainTextReport = "Test.";
                        const string htmlReport = """
                                                  <h2>Test</h2>
                                                  """;

                        await mailSender.SendReplyReportAsync(message, plainTextReport, htmlReport, stoppingToken);
                        
                        processedUids.Add(uid);
                        await processedMessageStore.SaveAsync(mailboxKey, processedUids, stoppingToken);

                        await emailDeletionService.DeleteProcessedEmailAsync(folder, uid, stoppingToken);
                        processedUids.Remove(uid);
                    }
                    finally
                    {
                        message?.Dispose();
                    }
                }
                
                var recoveredDeletion = false;
                foreach (var uid in processedUids.ToArray())
                {
                    try
                    {
                        await emailDeletionService.DeleteProcessedEmailAsync(folder, uid, stoppingToken);
                        processedUids.Remove(uid);
                        recoveredDeletion = true;
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        logger.LogWarning(
                            ex,
                            "Could not delete previously processed message with UID {Uid}; retrying on the next poll.",
                            uid.Id);
                    }
                }

                if (recoveredDeletion)
                    await processedMessageStore.SaveAsync(mailboxKey, processedUids, stoppingToken);

                await client.DisconnectAsync(true, stoppingToken);

                if (firstPass)
                {
                    presenter.ShowInfo("Watching inbox for new messages…");
                    firstPass = false;
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Polling failed");
                presenter.ShowError(ex);
            }

            try
            {
                await Task.Delay(
                    TimeSpan.FromSeconds(_options.PollIntervalSeconds),
                    stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }
    
    private async Task<bool> HandleConsentAsync(
        IMailFolder folder,
        UniqueId uid,
        MimeMessage message,
        CancellationToken cancellationToken)
    {
        var autoSubmitted = message.Headers["Auto-Submitted"];
        if (!string.IsNullOrWhiteSpace(autoSubmitted) &&
            !autoSubmitted.Equals("no", StringComparison.OrdinalIgnoreCase))
        {
            await emailDeletionService.DeleteProcessedEmailAsync(folder, uid, cancellationToken);
            return true;
        }

        var senderAddress = message.From.Mailboxes.FirstOrDefault()?.Address;
        if (string.IsNullOrWhiteSpace(senderAddress))
            return false;

        if (ConsentCommandParser.TryParse(message.Subject, out var command))
        {
            await consentFlowService.HandleCommandAsync(senderAddress, command, cancellationToken);
            await emailDeletionService.DeleteProcessedEmailAsync(folder, uid, cancellationToken);
            return true;
        }

        var decision = await consentFlowService.CheckSenderAsync(senderAddress, cancellationToken);
        if (decision == ConsentDecision.Allowed)
            return false;
        
        await emailDeletionService.DeleteProcessedEmailAsync(folder, uid, cancellationToken);
        return true;
    }
}