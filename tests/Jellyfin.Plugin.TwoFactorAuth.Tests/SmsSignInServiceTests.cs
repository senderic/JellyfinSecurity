using System.Net;
using System.Net.Http.Json;
using Jellyfin.Plugin.TwoFactorAuth.Api;
using Jellyfin.Plugin.TwoFactorAuth.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Jellyfin.Plugin.TwoFactorAuth.Tests;

public sealed class SmsSignInServiceTests
{
    private const string AccountSid = "AC00000000000000000000000000000000";
    private const string ServiceSid = "VA00000000000000000000000000000000";
    private const string VerificationSid = "VE00000000000000000000000000000000";
    private const string Phone1 = "+12025550101";
    private const string Phone2 = "+12025550102";
    private static readonly Guid UserId = Guid.Parse("b12fec8c-d986-467f-8204-3b2fcbbc1a53");
    private static readonly string Contacts = $$"""{"{{Phone1}}":"{{UserId}}","{{Phone2}}":"{{UserId}}"}""";

    [Theory]
    [InlineData(SmsSignInService.BridgeProviderId, "sms_primary")]
    [InlineData("sms", "oidc:sms")]
    public void Sms_audit_source_is_distinct_from_oidc_slugs(string providerId, string expected)
    {
        Assert.Equal(expected, TwoFactorAuthProvider.BridgeAuditMethod(providerId, true));
    }

    [Fact]
    public void Sms_sign_in_cannot_replace_an_external_password_provider()
    {
        Assert.True(SecurityController.SupportsSmsProvider(null));
        Assert.True(SecurityController.SupportsSmsProvider(SignInProviderRestore.JellyfinDefaultProviderId));
        Assert.True(SecurityController.SupportsSmsProvider(SignInProviderRestore.PluginProviderId));
        Assert.False(SecurityController.SupportsSmsProvider("LdapAuthenticationProvider"));
    }

    [Fact]
    public void Multiple_numbers_can_be_preapproved_for_the_same_user()
    {
        var contacts = SmsSignInService.ReadContacts(Contacts);
        Assert.Equal(UserId, contacts[Phone1]);
        Assert.Equal(UserId, contacts[Phone2]);
    }

    [Theory]
    [InlineData("[]")]
    [InlineData("{")]
    [InlineData("""{"+12025550101":"00000000-0000-0000-0000-000000000000"}""")]
    [InlineData("""{"+12025550101":"b12fec8c-d986-467f-8204-3b2fcbbc1a53","+12025550101":"9243b924-02d4-4286-899d-897541417f75"}""")]
    [InlineData("""{"+12025550101":"b12fec8c-d986-467f-8204-3b2fcbbc1a53","2025550102":"b12fec8c-d986-467f-8204-3b2fcbbc1a53"}""")]
    public void Invalid_or_ambiguous_enrollment_disables_the_mapping(string contacts)
        => Assert.Empty(SmsSignInService.ReadContacts(contacts));

    [Theory]
    [InlineData(Phone1)]
    [InlineData(Phone2)]
    public async Task Each_number_reaches_the_same_profile_and_the_challenge_is_single_use(string phone)
    {
        var handler = new VerifyHandler(phone);
        using var service = CreateService(handler);
        var challenge = SmsSignInService.NewChallengeId();

        await service.BeginAsync(challenge, phone, UserId, CancellationToken.None);
        Assert.Equal(UserId, await service.VerifyAsync(challenge, "123456", CancellationToken.None));
        Assert.Null(await service.VerifyAsync(challenge, "123456", CancellationToken.None));
        Assert.Equal(2, handler.Requests);
    }

    [Fact]
    public async Task An_unknown_or_mismatched_contact_does_not_send_a_text()
    {
        var handler = new VerifyHandler(Phone1);
        using var service = CreateService(handler);
        var challenge = SmsSignInService.NewChallengeId();

        await service.BeginAsync(challenge, "+12025550103", UserId, CancellationToken.None);
        await service.BeginAsync(challenge, Phone1, Guid.NewGuid(), CancellationToken.None);
        Assert.Null(await service.VerifyAsync(challenge, "123456", CancellationToken.None));
        Assert.Equal(0, handler.Requests);
    }

    [Fact]
    public async Task A_provider_approval_for_another_destination_is_never_accepted()
    {
        var handler = new VerifyHandler(Phone1) { ApprovedPhone = Phone2 };
        using var service = CreateService(handler);
        var challenge = SmsSignInService.NewChallengeId();

        await service.BeginAsync(challenge, Phone1, UserId, CancellationToken.None);
        Assert.Null(await service.VerifyAsync(challenge, "123456", CancellationToken.None));
    }

    [Fact]
    public async Task Five_rejected_checks_exhaust_the_challenge()
    {
        var handler = new VerifyHandler(Phone1);
        using var service = CreateService(handler);
        var challenge = SmsSignInService.NewChallengeId();

        await service.BeginAsync(challenge, Phone1, UserId, CancellationToken.None);
        for (var i = 0; i < 5; i++)
            Assert.Null(await service.VerifyAsync(challenge, "654321", CancellationToken.None));

        Assert.Null(await service.VerifyAsync(challenge, "123456", CancellationToken.None));
        Assert.Equal(6, handler.Requests);
    }

    [Fact]
    public async Task A_concurrent_check_cannot_redeem_the_same_challenge()
    {
        var checking = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var finish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var handler = new VerifyHandler(Phone1) { CheckStarted = checking, FinishCheck = finish };
        using var service = CreateService(handler);
        var challenge = SmsSignInService.NewChallengeId();

        await service.BeginAsync(challenge, Phone1, UserId, CancellationToken.None);
        var first = service.VerifyAsync(challenge, "123456", CancellationToken.None);
        await checking.Task.WaitAsync(TimeSpan.FromSeconds(5));
        try
        {
            Assert.Null(await service.VerifyAsync(challenge, "123456", CancellationToken.None));
        }
        finally
        {
            finish.TrySetResult();
        }
        Assert.Equal(UserId, await first);
        Assert.Equal(2, handler.Requests);
    }

    [Fact]
    public async Task An_expired_challenge_does_not_call_the_provider()
    {
        var handler = new VerifyHandler(Phone1);
        var clock = new TestClock();
        using var service = new SmsSignInService(new HttpClient(handler), NullLogger<SmsSignInService>.Instance,
            Contacts, AccountSid, "test-token", ServiceSid, clock);
        var challenge = SmsSignInService.NewChallengeId();

        await service.BeginAsync(challenge, Phone1, UserId, CancellationToken.None);
        clock.Advance(TimeSpan.FromMinutes(5));

        Assert.Null(await service.VerifyAsync(challenge, "123456", CancellationToken.None));
        Assert.Equal(1, handler.Requests);
    }

    private sealed class TestClock : TimeProvider
    {
        private DateTimeOffset _now = DateTimeOffset.UtcNow;

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan duration) => _now += duration;
    }

    private static SmsSignInService CreateService(HttpMessageHandler handler)
        => new(new HttpClient(handler), NullLogger<SmsSignInService>.Instance, Contacts, AccountSid, "test-token", ServiceSid);

    private sealed class VerifyHandler(string phone) : HttpMessageHandler
    {
        public string? ApprovedPhone { get; init; }
        public TaskCompletionSource? CheckStarted { get; init; }
        public TaskCompletionSource? FinishCheck { get; init; }
        public int Requests { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal("verify.twilio.com", request.RequestUri!.Host);
            Assert.Equal("Basic", request.Headers.Authorization?.Scheme);
            var fields = await request.Content!.ReadAsStringAsync(cancellationToken);
            var start = request.RequestUri.AbsolutePath.EndsWith("/Verifications", StringComparison.Ordinal);
            if (start)
            {
                Assert.Contains("Channel=sms", fields, StringComparison.Ordinal);
                Assert.Contains("To=" + Uri.EscapeDataString(phone), fields, StringComparison.Ordinal);
            }
            else
            {
                Assert.Contains("VerificationSid=" + VerificationSid, fields, StringComparison.Ordinal);
                CheckStarted?.TrySetResult();
                if (FinishCheck is not null)
                    await FinishCheck.Task.WaitAsync(cancellationToken);
            }

            var approved = !start && fields.Contains("Code=123456", StringComparison.Ordinal);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new
                {
                    sid = VerificationSid,
                    to = approved ? ApprovedPhone ?? phone : phone,
                    status = approved ? "approved" : "pending",
                    service_sid = ServiceSid,
                }),
            };
        }
    }
}
