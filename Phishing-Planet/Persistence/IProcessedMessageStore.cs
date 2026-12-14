using MailKit;

namespace Phishing_Planet.Persistence;

public interface IProcessedMessageStore
{
    Task<IReadOnlySet<UniqueId>> LoadAsync(ProcessedMailboxKey key, CancellationToken cancellationToken = default);
    Task SaveAsync(ProcessedMailboxKey key, IEnumerable<UniqueId> processedUids, CancellationToken cancellationToken = default);
}
