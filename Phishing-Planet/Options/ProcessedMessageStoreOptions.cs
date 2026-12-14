namespace Phishing_Planet.Options;

public sealed class ProcessedMessageStoreOptions
{
    public const string SectionName = "ProcessedMessageStore";
    public string FilePath { get; set; } = "state/processed-messages.json";
}
