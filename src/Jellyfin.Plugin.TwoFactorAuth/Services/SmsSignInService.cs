using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.TwoFactorAuth.Services;

/// <summary>Verifies a preapproved phone number without exposing Jellyfin account identifiers to the caller.</summary>
public sealed class SmsSignInService : IDisposable
{
    // The colon keeps this internal source distinct from any configurable OIDC slug.
    internal const string BridgeProviderId = "internal:sms";
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);
    private readonly HttpClient _http;
    private readonly MemoryCache _challenges = new(new MemoryCacheOptions { SizeLimit = 256 });
    private readonly ILogger<SmsSignInService> _logger;
    private readonly TimeProvider _clock;
    private readonly IReadOnlyDictionary<string, Guid> _contacts;
    private readonly string _serviceSid;

    public SmsSignInService(ILogger<SmsSignInService> logger)
        : this(
            new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(8) },
            logger,
            Environment.GetEnvironmentVariable("JELLYFIN_SMS_CONTACTS"),
            Environment.GetEnvironmentVariable("JELLYFIN_SMS_TWILIO_ACCOUNT_SID"),
            Environment.GetEnvironmentVariable("JELLYFIN_SMS_TWILIO_AUTH_TOKEN"),
            Environment.GetEnvironmentVariable("JELLYFIN_SMS_TWILIO_SERVICE_SID"))
    {
    }

    internal SmsSignInService(HttpClient http, ILogger<SmsSignInService> logger,
        string? contactsJson, string? accountSid, string? authToken, string? serviceSid, TimeProvider? clock = null)
    {
        _http = http;
        _logger = logger;
        _clock = clock ?? TimeProvider.System;
        _contacts = ReadContacts(contactsJson);
        _serviceSid = serviceSid ?? string.Empty;
        Enabled = _contacts.Count > 0 && IsSid(accountSid, "AC")
            && IsSid(serviceSid, "VA") && !string.IsNullOrWhiteSpace(authToken);
        if (Enabled)
        {
            _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
                "Basic", Convert.ToBase64String(Encoding.ASCII.GetBytes(accountSid + ":" + authToken)));
        }
        else if (!string.IsNullOrWhiteSpace(contactsJson))
        {
            _logger.LogWarning("[2FA] SMS sign-in is disabled because its contacts or Twilio settings are invalid");
        }
    }

    public bool Enabled { get; }

    internal Guid? FindContact(string phone) => Enabled && _contacts.TryGetValue(phone, out var id) ? id : null;

    internal static string NewChallengeId() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32));

    internal async Task BeginAsync(string challengeId, string phone, Guid userId, CancellationToken cancellationToken)
    {
        if (FindContact(phone) != userId)
            return;

        var result = await PostAsync("Verifications", new Dictionary<string, string>
        {
            ["To"] = phone,
            ["Channel"] = "sms",
        }, cancellationToken).ConfigureAwait(false);

        if (result is { Status: "pending" } && IsSid(result.Sid, "VE")
            && string.Equals(result.To, phone, StringComparison.Ordinal))
        {
            _challenges.Set(challengeId, new Challenge(userId, phone, result.Sid!, _clock.GetUtcNow() + Lifetime),
                new MemoryCacheEntryOptions { Size = 1, AbsoluteExpirationRelativeToNow = Lifetime });
        }
    }

    internal async Task<Guid?> VerifyAsync(string challengeId, string code, CancellationToken cancellationToken)
    {
        if (!Enabled || code.Length is < 4 or > 10 || !code.All(char.IsAsciiDigit)
            || !_challenges.TryGetValue(challengeId, out Challenge? challenge) || challenge is null
            || Interlocked.CompareExchange(ref challenge.InFlight, 1, 0) != 0)
            return null;

        try
        {
            if (challenge.AttemptsRemaining <= 0 || challenge.ExpiresAt <= _clock.GetUtcNow()
                || FindContact(challenge.Phone) != challenge.UserId)
                return null;

            challenge.AttemptsRemaining--;
            var result = await PostAsync("VerificationCheck", new Dictionary<string, string>
            {
                ["VerificationSid"] = challenge.VerificationSid,
                ["Code"] = code,
            }, cancellationToken).ConfigureAwait(false);

            if (result is not { Status: "approved" } || challenge.ExpiresAt <= _clock.GetUtcNow()
                || !string.Equals(result.Sid, challenge.VerificationSid, StringComparison.Ordinal)
                || !string.Equals(result.To, challenge.Phone, StringComparison.Ordinal)
                || !_challenges.TryGetValue(challengeId, out Challenge? current)
                || !ReferenceEquals(current, challenge))
                return null;

            _challenges.Remove(challengeId);
            return challenge.UserId;
        }
        finally
        {
            Volatile.Write(ref challenge.InFlight, 0);
        }
    }

    private async Task<VerifyResult?> PostAsync(string resource, Dictionary<string, string> fields,
        CancellationToken cancellationToken)
    {
        try
        {
            using var content = new FormUrlEncodedContent(fields);
            using var response = await _http.PostAsync(
                new Uri($"https://verify.twilio.com/v2/Services/{_serviceSid}/{resource}"),
                content, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                return null;

            var result = await response.Content.ReadFromJsonAsync<VerifyResult>(cancellationToken).ConfigureAwait(false);
            return result?.ServiceSid == _serviceSid ? result : null;
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException or OperationCanceledException)
        {
            // A provider response or exception can contain the destination or verification code.
            _logger.LogWarning("[2FA] SMS verification provider request failed ({ErrorType})", ex.GetType().Name);
            return null;
        }
    }

    internal static IReadOnlyDictionary<string, Guid> ReadContacts(string? json)
    {
        var contacts = new Dictionary<string, Guid>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(json))
            return contacts;

        try
        {
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
                return contacts;

            foreach (var entry in document.RootElement.EnumerateObject())
            {
                if (contacts.Count >= 100 || !IsPhone(entry.Name) || entry.Value.ValueKind != JsonValueKind.String
                    || !entry.Value.TryGetGuid(out var userId) || userId == Guid.Empty
                    || !contacts.TryAdd(entry.Name, userId))
                {
                    contacts.Clear();
                    break;
                }
            }
        }
        catch (JsonException)
        {
            contacts.Clear();
        }

        return contacts;
    }

    private static bool IsPhone(string value)
        => value.Length is >= 9 and <= 16 && value[0] == '+' && value[1] is >= '1' and <= '9'
            && value.Skip(2).All(char.IsAsciiDigit);

    private static bool IsSid(string? value, string prefix)
        => value is { Length: 34 } && value.StartsWith(prefix, StringComparison.Ordinal)
            && value.Skip(2).All(char.IsAsciiHexDigit);

    public void Dispose()
    {
        _challenges.Dispose();
        _http.Dispose();
    }

    private sealed class Challenge(Guid userId, string phone, string verificationSid, DateTimeOffset expiresAt)
    {
        public Guid UserId { get; } = userId;
        public string Phone { get; } = phone;
        public string VerificationSid { get; } = verificationSid;
        public DateTimeOffset ExpiresAt { get; } = expiresAt;
        public int InFlight;
        public int AttemptsRemaining = 5;
    }

    private sealed record VerifyResult(string? Sid, string? To, string? Status,
        [property: JsonPropertyName("service_sid")] string? ServiceSid);
}
