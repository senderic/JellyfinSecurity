using System.ComponentModel.DataAnnotations;
using System.Globalization;
using Jellyfin.Data;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Database.Implementations.Enums;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace Jellyfin.Plugin.TwoFactorAuth.Api;

public partial class SecurityController
{
    public sealed class SmsStartRequest
    {
        [Required, StringLength(16)]
        public string Phone { get; set; } = string.Empty;
    }

    public sealed class SmsVerifyRequest
    {
        [Required, StringLength(64, MinimumLength = 64)]
        public string ChallengeId { get; set; } = string.Empty;

        [Required, StringLength(10, MinimumLength = 4)]
        public string Code { get; set; } = string.Empty;
    }

    [HttpPost("Sms/Start")]
    [AllowAnonymous]
    [RequestSizeLimit(4096)]
    [ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
    public async Task<IActionResult> SmsStart([FromBody] SmsStartRequest request, [FromServices] SmsSignInService sms)
    {
        if (SmsRequestRefusal(sms, "start", 5) is { } refusal)
            return refusal;

        var challengeId = SmsSignInService.NewChallengeId();
        var phone = request.Phone.Trim();
        var userId = sms.FindContact(phone);
        if (userId is { } id && await SmsAccountAsync(id).ConfigureAwait(false) is not null
            && _rateLimiter.CheckAndRecord("sms:account:" + id, 6, TimeSpan.FromMinutes(15)).allowed
            && _rateLimiter.CheckAndRecord("sms:send", 20, TimeSpan.FromMinutes(15)).allowed)
        {
            await sms.BeginAsync(challengeId, phone, id, HttpContext.RequestAborted).ConfigureAwait(false);
        }

        // Give unrecognized or throttled destinations the same response as sent messages.
        return Accepted(new { challengeId });
    }

    [HttpPost("Sms/Verify")]
    [AllowAnonymous]
    [RequestSizeLimit(4096)]
    [ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
    public async Task<IActionResult> SmsVerify([FromBody] SmsVerifyRequest request, [FromServices] SmsSignInService sms)
    {
        if (SmsRequestRefusal(sms, "verify", 12) is { } refusal)
            return refusal;

        var userId = await sms.VerifyAsync(request.ChallengeId, request.Code, HttpContext.RequestAborted)
            .ConfigureAwait(false);
        var user = userId is { } id ? await SmsAccountAsync(id).ConfigureAwait(false) : null;
        if (user is null)
            return Unauthorized(new { message = "The text-message code was not accepted." });

        await RouteThroughPluginProviderAsync(user, "SMS sign-in").ConfigureAwait(false);
        var token = _oidcBridge.Mint(user.Id, user.Username, SmsSignInService.BridgeProviderId);
        return Ok(new { username = user.Username, token });
    }

    private IActionResult? SmsRequestRefusal(SmsSignInService sms, string operation, int limit)
    {
        if (!sms.Enabled)
            return NotFound();

        if (!BypassEvaluator.IsSecureRequest(HttpContext)
            || HeaderSignIn.FromAnotherSite(Request.Headers["Sec-Fetch-Site"])
            || _bans.CheckBanned(BypassEvaluator.ResolveClientIp(HttpContext) ?? RateLimiter.ClientKey(HttpContext)) is not null)
            return StatusCode(StatusCodes.Status403Forbidden);

        var rate = _rateLimiter.CheckAndRecord("sms:" + operation + ":" + RateLimiter.ClientKey(HttpContext),
            limit, TimeSpan.FromMinutes(5));
        if (rate.allowed)
            return null;

        Response.Headers.Append("Retry-After", rate.retryAfterSeconds.ToString(CultureInfo.InvariantCulture));
        return StatusCode(StatusCodes.Status429TooManyRequests);
    }

    private async Task<User?> SmsAccountAsync(Guid userId)
    {
        var user = _userManager.GetUserById(userId);
        if (user is null || user.HasPermission(PermissionKind.IsDisabled)
            || user.HasPermission(PermissionKind.IsAdministrator)
            || !SupportsSmsProvider(user.AuthenticationProviderId)
            || await _store.IsLockedOutAsync(userId).ConfigureAwait(false)
            || !await _allowlist.IsAllowedAsync(userId, BypassEvaluator.ResolveClientIp(HttpContext)).ConfigureAwait(false))
            return null;

        return user;
    }

    internal static bool SupportsSmsProvider(string? providerId)
        => string.IsNullOrEmpty(providerId)
            || providerId == SignInProviderRestore.JellyfinDefaultProviderId
            || providerId == SignInProviderRestore.PluginProviderId;
}
