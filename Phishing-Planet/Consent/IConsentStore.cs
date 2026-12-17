namespace Phishing_Planet.Consent;

public interface IConsentStore
{
    Task<ConsentRecord?> FindAsync(string emailAddress, CancellationToken cancellationToken = default);
    Task SaveAsync(ConsentRecord record, CancellationToken cancellationToken = default);
}