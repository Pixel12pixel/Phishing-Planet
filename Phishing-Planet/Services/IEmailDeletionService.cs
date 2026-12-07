using MailKit;

namespace Phishing_Planet.Services;

public interface IEmailDeletionService
{

    Task DeleteProcessedEmailAsync(IMailFolder folder, UniqueId uid, CancellationToken cancellationToken = default);
}
