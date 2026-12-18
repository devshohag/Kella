using Kella.Core.Domain;
using Kella.Infrastructure.Alerting;
using Kella.Infrastructure.Security;

namespace Kella.Api.Endpoints;

/// <summary>
/// Email verification for direct Lite self-signup. AppSumo buyers are already
/// verified by AppSumo and skip this. The token is stored hashed, expires in
/// 48 hours, and the mail goes through the existing SMTP transport
/// (Kella:Smtp:*). If SMTP is not configured the account is still created,
/// the response says the mail could not be sent, and resend works once the
/// operator configures SMTP — the limitation is never hidden.
/// </summary>
public static class EmailVerification
{
    public static readonly TimeSpan TokenLifetime = TimeSpan.FromHours(48);
    public static readonly TimeSpan ResendCooldown = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Issues a fresh token on the user and tries to mail the link. The new
    /// token replaces the old one ONLY after the mail is actually sent, so a
    /// failed resend never invalidates a link already in the user's inbox.
    /// On first signup (no token yet) the token is stored even when sending
    /// fails, so the account stays visibly unverified and resend can work
    /// once SMTP is fixed. Any mail/config error returns false — signup
    /// must never 500 after the account row is saved.
    /// </summary>
    public static async Task<bool> IssueAsync(User user, SmtpNotification smtp,
        IConfiguration config, HttpContext http, CancellationToken ct)
    {
        var token = Tokens.Create("kev_");
        var now = DateTimeOffset.UtcNow;
        var sent = false;
        if (smtp.Configured)
        {
            var baseUrl = (config["Kella:PublicBaseUrl"] ?? $"{http.Request.Scheme}://{http.Request.Host}")
                .TrimEnd('/');
            var link = $"{baseUrl}/verify-email?token={Uri.EscapeDataString(token)}";
            try
            {
                await smtp.SendMailAsync(user.Email, "Verify your Kella email",
                    $"Hi {user.Name},\n\nConfirm this email address to finish setting up Kella " +
                    $"(enrollment, monitors, alert channels and your status page stay locked until you do):\n\n{link}\n\n" +
                    "The link expires in 48 hours. If you did not sign up, ignore this mail.\n",
                    ct);
                sent = true;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Bad SMTP host/port/from, auth failure, network: all mean
                // "mail not sent", never a 500 with a half-created account.
                sent = false;
            }
        }
        if (sent || user.EmailVerifyTokenHash is null)
        {
            user.EmailVerifyTokenHash = Tokens.Hash(token);
            user.EmailVerifyExpiresAt = now.Add(TokenLifetime);
            user.EmailVerifiedAt = null;
            if (sent) user.EmailVerifySentAt = now;
        }
        return sent;
    }
}
