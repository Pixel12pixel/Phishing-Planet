namespace Phishing_Planet.Consent;

public interface IConsentFlowService
{
    Task<ConsentDecision> CheckSenderAsync(
        string senderAddress,
        CancellationToken cancellationToken = default);
    Task HandleCommandAsync(
        string senderAddress,
        ConsentCommand command,
        CancellationToken cancellationToken = default);
}