namespace Phishing_Planet.Options;

public sealed class ConsentOptions
{
    public const string SectionName = "Consent";
    public bool Enabled { get; set; } = true;
    public string StorePath { get; set; } = "state/consents.json";
    public string ConsentVersion { get; set; } = "1.0";
    public string ControllerName { get; set; } = "Phishing-Planet";
    public string ContactEmail { get; set; } = "privacy@phishing.local";
    public int RequestCooldownHours { get; set; } = 24;
}
