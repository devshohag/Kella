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

    /// <summary>Issues a fresh token on the user and tries to mail the link.</summary>
    public static async Task<bool> IssueAsync(User user, SmtpNotification smtp,
        IConfiguration config, HttpContext http, CancellationToken ct)
    {
        var token = Tokens.Create("kev_");
        var now = DateTimeOffset.UtcNow;
        user.EmailVerifyTokenHash = Tokens.Hash(token);
        user.EmailVerifyExpiresAt = now.Add(TokenLifetime);
        user.EmailVerifySentAt = now;
        user.EmailVerifiedAt = null;
        if (!smtp.Configured) return false;
        var baseUrl = (config["Kella:PublicBaseUrl"] ?? $"{http.Request.Scheme}://{http.Request.Host}")
            .TrimEnd('/');
        var link = $"{baseUrl}/verify-email?token={Uri.EscapeDataString(token)}";
        try
        {
            await smtp.SendMailAsync(user.Email, "Verify your Kella email",
                $"Hi {user.Name},\n\nConfirm this email address to finish setting up Kella " +
                $"(agent enrollment stays locked until you do):\n\n{link}\n\n" +
                "The link expires in 48 hours. If you did not sign up, ignore this mail.\n",
                ct);
            return true;
        }
        catch (Exception ex) when (ex is System.Net.Mail.SmtpException or InvalidOperationException)
        {
            return false;
        }
    }
}
