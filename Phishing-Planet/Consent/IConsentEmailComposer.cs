namespace Phishing_Planet.Consent;

public interface IConsentEmailComposer
{
    ConsentEmail CreateRequest();
    ConsentEmail CreateAcceptance();
    ConsentEmail CreateDecline();
    ConsentEmail CreateRevocation();
}