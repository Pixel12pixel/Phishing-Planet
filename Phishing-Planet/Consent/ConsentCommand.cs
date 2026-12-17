using System.Text.RegularExpressions;

namespace Phishing_Planet.Consent;

public enum ConsentCommand
{
    Accept,
    Decline,
    Revoke
}

public static partial class ConsentCommandParser
{
    [GeneratedRegex(
        @"^(?:(?:re|fwd|aw)\s*:\s*)*consent\s*[:\-–]?\s*(accept|decline|revoke)\s*$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex CommandPattern();

    public static bool TryParse(string? subject, out ConsentCommand command)
    {
        command = default;

        if (string.IsNullOrWhiteSpace(subject))
            return false;

        var match = CommandPattern().Match(subject.Trim());
        if (!match.Success)
            return false;

        var value = match.Groups[1].Value;

        command = value.Equals("accept", StringComparison.OrdinalIgnoreCase)
            ? ConsentCommand.Accept
            : value.Equals("decline", StringComparison.OrdinalIgnoreCase)
                ? ConsentCommand.Decline
                : ConsentCommand.Revoke;

        return true;
    }

    public static string ToSubject(ConsentCommand command) =>
        $"CONSENT: {command.ToString().ToUpperInvariant()}";
}
