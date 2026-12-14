namespace Phishing_Planet.Persistence;


public sealed record ProcessedMailboxKey(
    string Host,
    int Port,
    string Username,
    string Folder,
    uint UidValidity)
{
    public string Mailbox => $"{Host}:{Port}/{Username}/{Folder}";
}
