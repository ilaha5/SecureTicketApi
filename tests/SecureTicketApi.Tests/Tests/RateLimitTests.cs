using System.Net;
using System.Net.Http.Json;
using SecureTicketApi.Domain;
using SecureTicketApi.Tests.Infrastructure;
using Xunit;

namespace SecureTicketApi.Tests.Tests;

/// <summary>Rate Limiting: həddindən artıq sorğu (hoarding, brute force) 429 ilə dayandırılır. Limitlər bu fabrikdə kiçikdir.</summary>
[Trait("Threat", "Rate Limiting / DoS / Brute force")]
public class RateLimitTests(StrictRateLimitFactory factory) : IClassFixture<StrictRateLimitFactory>
{
    [Fact(DisplayName = "ZƏİFLİK: limitsiz endpointə 12 sorğu göndərilir -> hamısı qəbul edilir, 12 yer tutulur")]
    public async Task Vulnerable_NoRateLimit_AllRequestsAccepted()
    {
        var (_, seats) = await factory.CreateEventAsync();
        var attacker = await factory.CreateUserAsync();

        var statuses = new List<HttpStatusCode>();
        foreach (var seatId in seats.Values.Take(12))
            statuses.Add((await attacker.Client.PostAsJsonAsync("/lab/vulnerable/reservations", new { seatId })).StatusCode);

        Assert.DoesNotContain(HttpStatusCode.TooManyRequests, statuses);
        Assert.All(statuses, s => Assert.Equal(HttpStatusCode.Created, s));
    }

    [Fact(DisplayName = "MÜDAFİƏ: eyni istifadəçinin 12 rezervasiya sorğusundan yalnız 5-i limitdən keçir, qalanı 429 alır")]
    public async Task Secure_Booking_IsRateLimitedPerUser()
    {
        var (_, seats) = await factory.CreateEventAsync();
        var user = await factory.CreateUserAsync();

        var responses = new List<HttpResponseMessage>();
        foreach (var seatId in seats.Values.Take(12)) responses.Add(await user.ReserveAsync(seatId));

        Assert.Equal(7, responses.Count(r => r.StatusCode == HttpStatusCode.TooManyRequests));
        Assert.DoesNotContain(responses.Take(5), r => r.StatusCode == HttpStatusCode.TooManyRequests);

        var limited = responses.First(r => r.StatusCode == HttpStatusCode.TooManyRequests);
        Assert.True(limited.Headers.Contains("Retry-After"));
        Assert.Equal("rate_limited", await limited.ErrorCodeAsync());
    }

    [Fact(DisplayName = "MÜDAFİƏ: limit istifadəçi başınadır - başqa istifadəçi təsirlənmir")]
    public async Task Secure_RateLimit_IsPerUser()
    {
        var (_, seats) = await factory.CreateEventAsync();
        var noisy = await factory.CreateUserAsync();
        var calm = await factory.CreateUserAsync();

        foreach (var seatId in seats.Values.Take(8)) await noisy.ReserveAsync(seatId);   // noisy limiti keçdi

        var response = await calm.ReserveAsync(seats.Values.Last());
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
    }

    [Fact(DisplayName = "MÜDAFİƏ (brute force): eyni IP-dən 6 səhv giriş cəhdindən 3-ü keçir, qalanı 429 alır")]
    public async Task Secure_Login_BruteForce_IsLimited()
    {
        var user = await factory.CreateUserAsync();
        var anonymous = factory.CreateClient();

        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 6; i++)
        {
            var response = await anonymous.PostAsJsonAsync("/api/auth/login", new { email = user.Email, password = $"wrong-password-{i}-Abc" });
            statuses.Add(response.StatusCode);
        }

        Assert.Equal(3, statuses.Count(s => s == HttpStatusCode.Unauthorized));
        Assert.Equal(3, statuses.Count(s => s == HttpStatusCode.TooManyRequests));

        // Limit dolduqdan sonra hətta DÜZGÜN parol da müvəqqəti qəbul edilmir
        var correct = await anonymous.PostAsJsonAsync("/api/auth/login", new { email = user.Email, password = ApiFactory.TestPassword });
        Assert.Equal(HttpStatusCode.TooManyRequests, correct.StatusCode);
    }
}
