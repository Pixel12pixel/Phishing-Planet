namespace Phishing_Planet.Consent;

public sealed record ConsentRecord(
    string Address,
    ConsentStatus Status,
    string ConsentVersion,
    DateTimeOffset UpdatedAt);
