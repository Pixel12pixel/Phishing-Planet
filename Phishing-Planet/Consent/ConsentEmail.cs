namespace Phishing_Planet.Consent;

public sealed record ConsentEmail(
    string Subject,
    string PlainText,
    string Html);
