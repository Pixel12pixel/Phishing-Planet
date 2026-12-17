using System.Net;
using System.Text;
using Microsoft.Extensions.Options;
using Phishing_Planet.Options;

namespace Phishing_Planet.Consent;

public sealed class ConsentEmailComposer(
    IOptions<ConsentOptions> consentOptions,
    IOptions<MailWatcherOptions> watcherOptions)
    : IConsentEmailComposer
{
    private const string ParagraphStyle = "margin:0 0 16px;font-size:16px;line-height:1.65;color:#1f2937;";
    private const string SectionTitleStyle = "margin:26px 0 10px;font-size:17px;line-height:1.4;color:#0b3b8f;";
    private const string ListStyle = "margin:0 0 8px;padding-left:20px;font-size:15px;line-height:1.65;color:#1f2937;";
    private const string ListItemStyle = "margin:0 0 8px;";
    private const string NoteStyle = "margin:18px 0 0;font-size:13px;line-height:1.65;color:#6b7280;";
    private const string CodeStyle = "background:#f1f5f9;border-radius:4px;padding:1px 5px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px;";
    private const string FooterStyle = "margin:0;font-size:12px;line-height:1.7;color:#6b7280;";

    private readonly ConsentOptions _consent = consentOptions.Value;
    private readonly string _inboxAddress = watcherOptions.Value.Username;

    public ConsentEmail CreateRequest()
    {
        var inbox = Encode(_inboxAddress);
        var controller = Encode(_consent.ControllerName);
        var contact = Encode(_consent.ContactEmail);
        var version = Encode(_consent.ConsentVersion);

        var html = Layout(
            preheader: "We delete forwarded mail immediately and need your consent before analyzing it.",
            heading: "Your consent is needed before we analyze forwarded email",
            bodyHtml: string.Concat(
                Paragraph("Hi,"),
                Paragraph(
                    $"You forwarded an email to <strong>{inbox}</strong>. Phishing-Planet deletes every " +
                    "incoming message immediately and only analyzes a forwarded message after its sender " +
                    "has given explicit consent. This is that consent request."),
                Paragraph(
                    "The message you just sent was deleted without being analyzed. After you agree, " +
                    "forward the suspicious email again and the analysis will run."),
                Section(
                    "Your data and your rights (GDPR)",
                    [
                        $"Data controller: {controller} — {contact}.",
                        "Legal basis: your consent (Art. 6(1)(a) GDPR). Without it, nothing you forward is analyzed.",
                        "Data processed: the forwarded message's headers, body, links and attachments, plus the report generated for you.",
                        "Retention: message content is deleted immediately after analysis. The only thing stored is your consent decision (email address, status, consent version and timestamp) until you revoke it.",
                        "Recipients: the optional VirusTotal threat-intelligence service (hashes, URLs and domains only). Your data is never sold or shared otherwise.",
                        "Your rights: access, rectification, erasure, restriction, portability, objection, and withdrawal of consent at any time.",
                        "Withdrawing consent: use the “Revoke consent” button. It does not affect the lawfulness of processing before withdrawal; afterwards a minimal record of the withdrawal is kept so you are not contacted again.",
                        "The phishing score is informational and has no legal effect."
                    ]),
                ButtonRow(
                [
                    new Button("✅ I agree — analyze my forwards", "CONSENT: ACCEPT", "#1a7f37", "#ffffff"),
                    new Button("Decline", "CONSENT: DECLINE", "#ffffff", "#374151", "#d1d5db"),
                    new Button("Revoke consent", "CONSENT: REVOKE", "#ffffff", "#b42318", "#fca5a5")
                ]),
                Note(
                    $"Buttons may not work in every mail client. You can also send an email to " +
                    $"<strong>{inbox}</strong> with the subject <code style=\"{CodeStyle}\">CONSENT: ACCEPT</code>, " +
                    $"<code style=\"{CodeStyle}\">CONSENT: DECLINE</code> or " +
                    $"<code style=\"{CodeStyle}\">CONSENT: REVOKE</code>.")),
            footerHtml: Footer(version, contact));

        var plainText = BuildPlainText(
            "CONSENT REQUIRED — confirm before Phishing-Planet analyzes your email",
            [
                "Hi,",
                $"You forwarded an email to {_inboxAddress}. Phishing-Planet deletes every incoming message " +
                "immediately and only analyzes a forwarded message after its sender has given explicit consent. " +
                "This is that consent request.",
                "The message you just sent was deleted without being analyzed. After you agree, forward the " +
                "suspicious email again and the analysis will run."
            ],
            [
                ("Your data and your rights (GDPR)",
                [
                    $"Data controller: {_consent.ControllerName} — {_consent.ContactEmail}.",
                    "Legal basis: your consent (Art. 6(1)(a) GDPR). Without it, nothing you forward is analyzed.",
                    "Data processed: the forwarded message's headers, body, links and attachments, plus the report generated for you.",
                    "Retention: message content is deleted immediately after analysis. The only thing stored is your consent decision (email address, status, consent version and timestamp) until you revoke it.",
                    "Recipients: the optional VirusTotal threat-intelligence service (hashes, URLs and domains only). Your data is never sold or shared otherwise.",
                    "Your rights: access, rectification, erasure, restriction, portability, objection, and withdrawal of consent at any time.",
                    "Withdrawing consent: reply with the subject CONSENT: REVOKE. It does not affect the lawfulness of processing before withdrawal; afterwards a minimal record of the withdrawal is kept so you are not contacted again.",
                    "The phishing score is informational and has no legal effect."
                ])
            ],
            [
                "I AGREE — reply to this email with the subject: CONSENT: ACCEPT",
                "DECLINE — reply with the subject: CONSENT: DECLINE",
                "REVOKE CONSENT — reply with the subject: CONSENT: REVOKE"
            ]);

        return new ConsentEmail(
            "Consent required — confirm before Phishing-Planet analyzes your email",
            plainText,
            html);
    }

    public ConsentEmail CreateAcceptance()
    {
        var inbox = Encode(_inboxAddress);
        var contact = Encode(_consent.ContactEmail);
        var version = Encode(_consent.ConsentVersion);

        var html = Layout(
            preheader: "Your consent is saved. Forward suspicious emails and get a phishing report.",
            heading: "Consent saved — you can now forward suspicious emails",
            bodyHtml: string.Concat(
                Paragraph($"Thanks! Your consent was recorded for <strong>{inbox}</strong>."),
                Paragraph("From now on, when you forward a suspicious email to this address:"),
                BulletList(
                [
                    "it is analyzed with rules, AI heuristics and optional VirusTotal lookups;",
                    "you receive an report with the phishing risk score, technical findings, highlighted manipulation techniques and a one-sentence summary of what the sender wants;",
                    "the original message and everything derived from it are deleted from the mail server immediately after the report is sent."
                ]),
                Paragraph(
                    "You can withdraw this consent at any time with the button below. Withdrawal does not " +
                    "affect analyses that already happened."),
                ButtonRow(
                [
                    new Button("Revoke consent", "CONSENT: REVOKE", "#ffffff", "#b42318", "#fca5a5")
                ]),
                Note(
                    $"If the button does not work, send an email to <strong>{inbox}</strong> with the subject " +
                    $"<code style=\"{CodeStyle}\">CONSENT: REVOKE</code>.")),
            footerHtml: Footer(version, contact));

        var plainText = BuildPlainText(
            "CONSENT SAVED — you can now forward suspicious emails",
            [
                $"Thanks! Your consent was recorded for {_inboxAddress}.",
                "From now on, when you forward a suspicious email to this address:",
                "- it is analyzed with rules, AI heuristics and optional VirusTotal lookups;",
                "- you receive an report with the phishing risk score, technical findings, highlighted manipulation techniques and a one-sentence summary of what the sender wants;",
                "- the original message and everything derived from it are deleted from the mail server immediately after the report is sent.",
                "You can withdraw this consent at any time by replying with the subject CONSENT: REVOKE. " +
                "Withdrawal does not affect analyses that already happened."
            ],
            [],
            []);

        return new ConsentEmail(
            "Consent saved — Phishing-Planet can analyze your forwarded email",
            plainText,
            html);
    }

    public ConsentEmail CreateDecline()
    {
        var inbox = Encode(_inboxAddress);
        var contact = Encode(_consent.ContactEmail);
        var version = Encode(_consent.ConsentVersion);

        var html = Layout(
            preheader: "You declined consent. Nothing you send will be analyzed.",
            heading: "Consent declined — nothing will be analyzed",
            bodyHtml: string.Concat(
                Paragraph(
                    "You declined consent. The message you just forwarded was deleted without being " +
                    "analyzed, and while consent is declined nothing you send to this address will be " +
                    "read or answered."),
                Paragraph(
                    "Changed your mind? You can accept at any time with the button below — then forward " +
                    "the suspicious email again and it will be analyzed."),
                ButtonRow(
                [
                    new Button("I agree — analyze my forwards", "CONSENT: ACCEPT", "#1a7f37", "#ffffff")
                ]),
                Note(
                    $"If the button does not work, send an email to <strong>{inbox}</strong> with the subject " +
                    $"<code style=\"{CodeStyle}\">CONSENT: ACCEPT</code>.")),
            footerHtml: Footer(version, contact));

        var plainText = BuildPlainText(
            "CONSENT DECLINED — nothing will be analyzed",
            [
                "You declined consent. The message you just forwarded was deleted without being analyzed, " +
                "and while consent is declined nothing you send to this address will be read or answered.",
                "Changed your mind? You can accept at any time by replying with the subject CONSENT: ACCEPT — " +
                "then forward the suspicious email again and it will be analyzed."
            ],
            [],
            []);

        return new ConsentEmail(
            "Consent declined — your forwarded email will not be analyzed",
            plainText,
            html);
    }

    public ConsentEmail CreateRevocation()
    {
        var inbox = Encode(_inboxAddress);
        var contact = Encode(_consent.ContactEmail);
        var version = Encode(_consent.ConsentVersion);

        var html = Layout(
            preheader: "Your consent was withdrawn. Forwarded messages will not be analyzed.",
            heading: "Consent revoked — processing stopped",
            bodyHtml: string.Concat(
                Paragraph(
                    "Your consent was withdrawn. Messages you forward from now on will be deleted " +
                    "without being analyzed."),
                Paragraph(
                    "Your message content was already deleted after analysis. We keep only a minimal record " +
                    $"of your withdrawal (address, status and timestamp) so that we do not contact you again. " +
                    $"Write to <strong>{contact}</strong> if you want that record erased as well."),
                Paragraph(
                    "Do you want to re-enable analysis? Use the button below and forward the email again."),
                ButtonRow(
                [
                    new Button("Re-enable analysis", "CONSENT: ACCEPT", "#1a7f37", "#ffffff")
                ]),
                Note(
                    $"If the button does not work, send an email to <strong>{inbox}</strong> with the subject " +
                    $"<code style=\"{CodeStyle}\">CONSENT: ACCEPT</code>.")),
            footerHtml: Footer(version, contact));

        var plainText = BuildPlainText(
            "CONSENT REVOKED — processing stopped",
            [
                $"Your consent was withdrawn. Messages you forward to {_inboxAddress} from now on will be " +
                "deleted without being analyzed.",
                $"Your message content was already deleted after analysis. We keep only a minimal record of " +
                $"your withdrawal (address, status and timestamp) so that we do not contact you again. Write " +
                $"to {_consent.ContactEmail} if you want that record erased as well.",
                "Do you want to re-enable analysis? Reply with the subject CONSENT: ACCEPT and forward the " +
                "email again."
            ],
            [],
            []);

        return new ConsentEmail(
            "Consent revoked — your forwarded email will not be analyzed",
            plainText,
            html);
    }

    private static string Layout(string preheader, string heading, string bodyHtml, string footerHtml) =>
        $"""
         <!DOCTYPE html>
         <html lang="en">
         <head>
           <meta charset="utf-8" />
           <meta name="viewport" content="width=device-width, initial-scale=1" />
           <title>{Encode(heading)}</title>
         </head>
         <body style="margin:0;padding:0;background:#eef1f5;">
           <div style="display:none;max-height:0;max-width:0;overflow:hidden;opacity:0;font-size:1px;line-height:1px;">{preheader}</div>
           <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#eef1f5;padding:28px 12px;">
             <tr>
               <td align="center">
                 <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:620px;background:#ffffff;border-radius:14px;overflow:hidden;">
                   <tr>
                     <td style="background:#0b3b8f;padding:28px 32px;">
                       <div style="font-size:12px;letter-spacing:2px;text-transform:uppercase;color:#a9c1ff;font-weight:700;">Phishing&#8209;Planet</div>
                       <h1 style="margin:10px 0 0;font-size:24px;line-height:1.3;color:#ffffff;font-weight:700;">{Encode(heading)}</h1>
                     </td>
                   </tr>
                   <tr>
                     <td style="padding:30px 32px 10px;">{bodyHtml}</td>
                   </tr>
                   <tr>
                     <td style="padding:18px 32px 28px;border-top:1px solid #e5e7eb;">{footerHtml}</td>
                   </tr>
                 </table>
               </td>
             </tr>
           </table>
         </body>
         </html>
         """;

    private static string Paragraph(string html) => $"<p style=\"{ParagraphStyle}\">{html}</p>";

    private static string Section(string title, IReadOnlyList<string> bullets) =>
        $"<h2 style=\"{SectionTitleStyle}\">{Encode(title)}</h2>{BulletList(bullets)}";

    private static string BulletList(IReadOnlyList<string> bullets)
    {
        var builder = new StringBuilder();
        builder.Append($"<ul style=\"{ListStyle}\">");

        foreach (var bullet in bullets)
            builder.Append($"<li style=\"{ListItemStyle}\">{bullet}</li>");

        builder.Append("</ul>");
        return builder.ToString();
    }

    private string ButtonRow(IReadOnlyList<Button> buttons)
    {
        var builder = new StringBuilder();
        builder.Append("<div style=\"margin:26px 0 6px;\">");

        foreach (var button in buttons)
        {
            var border = button.Border is null ? string.Empty : $"border:1px solid {button.Border};";

            builder.Append(
                $"<a href=\"{MailtoFor(button.Subject)}\" style=\"display:inline-block;margin:0 8px 10px 0;" +
                $"padding:12px 20px;border-radius:8px;background:{button.Background};color:{button.Foreground};" +
                $"{border}font-size:15px;font-weight:600;text-decoration:none;\">{button.Label}</a>");
        }

        builder.Append("</div>");
        return builder.ToString();
    }

    private string MailtoFor(string subject) =>
        $"mailto:{_inboxAddress}?subject={Uri.EscapeDataString(subject)}";

    private static string Note(string html) => $"<p style=\"{NoteStyle}\">{html}</p>";

    private static string Footer(string version, string contact) =>
        $"<p style=\"{FooterStyle}\">Phishing&#8209;Planet · consent version {version} · {contact}<br />" +
        "This message was generated automatically. Consent commands are processed automatically.</p>";

    private static string BuildPlainText(
        string heading,
        IReadOnlyList<string> paragraphs,
        IReadOnlyList<(string Title, IReadOnlyList<string> Bullets)> sections,
        IReadOnlyList<string> actions)
    {
        var builder = new StringBuilder();

        builder.AppendLine(heading);
        builder.AppendLine(new string('─', Math.Min(heading.Length, 72)));
        builder.AppendLine();

        foreach (var paragraph in paragraphs)
        {
            builder.AppendLine(paragraph);
            builder.AppendLine();
        }

        foreach (var (title, bullets) in sections)
        {
            builder.AppendLine(title.ToUpperInvariant());
            foreach (var bullet in bullets)
                builder.AppendLine($"  - {bullet}");

            builder.AppendLine();
        }

        if (actions.Count > 0)
        {
            builder.AppendLine("HOW TO RESPOND");
            foreach (var action in actions)
                builder.AppendLine($"  * {action}");

            builder.AppendLine();
        }

        builder.AppendLine("This message was generated automatically.");

        return builder.ToString().TrimEnd() + Environment.NewLine;
    }

    private static string Encode(string? value) => WebUtility.HtmlEncode(value ?? string.Empty);

    private sealed record Button(
        string Label,
        string Subject,
        string Background,
        string Foreground,
        string? Border = null);
}
