using MailKit;
using Microsoft.Extensions.Logging;

namespace Phishing_Planet.Services;

public sealed partial class EmailDeletionService(ILogger<EmailDeletionService> logger)
    : IEmailDeletionService
{
    public async Task DeleteProcessedEmailAsync(IMailFolder folder, UniqueId uid, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(folder);

        await folder
            .AddFlagsAsync(uid, MessageFlags.Deleted, silent: true, cancellationToken)
            .ConfigureAwait(false);
        
        await folder
            .ExpungeAsync([uid], cancellationToken)
            .ConfigureAwait(false);

        LogDeletedProcessedMessageWithUidUidFromTheMailbox(uid.Id);
    }

    [LoggerMessage(LogLevel.Information, "Deleted processed message with UID {Uid} from the mailbox.")]
    partial void LogDeletedProcessedMessageWithUidUidFromTheMailbox(uint uid);
}
