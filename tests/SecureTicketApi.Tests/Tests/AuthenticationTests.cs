using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using SecureTicketApi.Domain;
using SecureTicketApi.Tests.Infrastructure;
using Xunit;

namespace SecureTicketApi.Tests.Tests;

/// <summary>JWT yoxlaması, avtorizasiya, qeydiyyat və giriş.</summary>
[Trait("Threat", "Authentication / JWT")]
public class AuthenticationTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private const string Url = "/api/reservations";

    private HttpClient ClientWithToken(string? token)
    {
        var client = factory.CreateClient();
        if (token is not null) client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }

    [Fact(DisplayName = "Token olmadan qorunan endpointə müraciət -> 401")]
    public async Task NoToken_Returns401()
        => Assert.Equal(HttpStatusCode.Unauthorized, (await ClientWithToken(null).GetAsync(Url)).StatusCode);

    [Fact(DisplayName = "Etibarsız (zibil) token -> 401")]
    public async Task GarbageToken_Returns401()
        => Assert.Equal(HttpStatusCode.Unauthorized, (await ClientWithToken("not.a.jwt").GetAsync(Url)).StatusCode);

    [Fact(DisplayName = "Başqa açarla imzalanmış token -> 401")]
    public async Task TokenSignedWithOtherKey_Returns401()
    {
        var token = TestHelpers.MakeToken("attacker-controlled-signing-key-0123456789-xyz");
        Assert.Equal(HttpStatusCode.Unauthorized, (await ClientWithToken(token).GetAsync(Url)).StatusCode);
    }

    [Fact(DisplayName = "Müddəti bitmiş token -> 401")]
    public async Task ExpiredToken_Returns401()
    {
        var token = TestHelpers.MakeToken(ApiFactory.JwtKey, expires: DateTime.UtcNow.AddHours(-1));
        Assert.Equal(HttpStatusCode.Unauthorized, (await ClientWithToken(token).GetAsync(Url)).StatusCode);
    }

    [Fact(DisplayName = "Yanlış audience və ya issuer olan token -> 401")]
    public async Task WrongAudienceOrIssuer_Returns401()
    {
        var wrongAudience = TestHelpers.MakeToken(ApiFactory.JwtKey, audience: "some-other-api");
        var wrongIssuer = TestHelpers.MakeToken(ApiFactory.JwtKey, issuer: "evil-issuer");
        Assert.Equal(HttpStatusCode.Unauthorized, (await ClientWithToken(wrongAudience).GetAsync(Url)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await ClientWithToken(wrongIssuer).GetAsync(Url)).StatusCode);
    }

    [Fact(DisplayName = "İmzasız token (alg=none) ilə Admin rolu iddiası -> 401")]
    public async Task AlgNoneToken_Returns401()
    {
        var header = TestHelpers.Base64Url("{\"alg\":\"none\",\"typ\":\"JWT\"}");
        var exp = DateTimeOffset.UtcNow.AddMinutes(10).ToUnixTimeSeconds();
        var payload = TestHelpers.Base64Url($"{{\"sub\":\"{Guid.NewGuid()}\",\"role\":\"Admin\",\"iss\":\"secure-ticket-api\",\"aud\":\"secure-ticket-clients\",\"exp\":{exp}}}");
        var token = $"{header}.{payload}.";

        Assert.Equal(HttpStatusCode.Unauthorized, (await ClientWithToken(token).GetAsync(Url)).StatusCode);
    }

    [Fact(DisplayName = "Tokenin məzmunu (role=Admin) dəyişdirilib, imza saxlanılıb -> 401")]
    public async Task TamperedPayload_Returns401()
    {
        var user = await factory.CreateUserAsync();
        var parts = user.Token.Split('.');
        var original = Encoding.UTF8.GetString(Convert.FromBase64String(PadBase64(parts[1])));
        var tamperedJson = original.Replace("\"role\":\"User\"", "\"role\":\"Admin\"");
        Assert.NotEqual(original, tamperedJson);   // dəyişiklik həqiqətən edilib
        var tampered = $"{parts[0]}.{TestHelpers.Base64Url(tamperedJson)}.{parts[2]}";

        Assert.Equal(HttpStatusCode.Unauthorized, (await ClientWithToken(tampered).GetAsync("/api/reservations")).StatusCode);
    }

    private static string PadBase64(string value)
    {
        var s = value.Replace('-', '+').Replace('_', '/');
        return s.PadRight(s.Length + (4 - s.Length % 4) % 4, '=');
    }

    [Fact(DisplayName = "Etibarlı token ilə sorğu -> 200")]
    public async Task ValidToken_Returns200()
    {
        var user = await factory.CreateUserAsync();
        Assert.Equal(HttpStatusCode.OK, (await user.Client.GetAsync(Url)).StatusCode);
    }

    [Fact(DisplayName = "Adi istifadəçi tədbir yarada bilmir (403), administrator yarada bilir (201)")]
    public async Task OnlyAdmin_CanCreateEvents()
    {
        var user = await factory.CreateUserAsync();
        var admin = await factory.CreateUserAsync(UserRole.Admin);
        var body = new { name = "Concert", venue = "Hall", startsAtUtc = DateTime.UtcNow.AddDays(10), rowCount = 3, seatsPerRow = 10 };

        Assert.Equal(HttpStatusCode.Forbidden, (await user.Client.PostAsJsonAsync("/api/events", body)).StatusCode);

        var created = await admin.Client.PostAsJsonAsync("/api/events", body);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        Assert.Contains("\"seatCount\":30", await created.Content.ReadAsStringAsync());
    }

    [Fact(DisplayName = "Tədbir yaradılarkən həddindən çox yer (>500) rədd edilir (resurs tükənməsi)")]
    public async Task EventTooLarge_IsRejected()
    {
        var admin = await factory.CreateUserAsync(UserRole.Admin);
        var body = new { name = "Huge", venue = "Stadium", startsAtUtc = DateTime.UtcNow.AddDays(10), rowCount = 26, seatsPerRow = 50 };

        Assert.Equal(HttpStatusCode.BadRequest, (await admin.Client.PostAsJsonAsync("/api/events", body)).StatusCode);
    }

    // ---------------------------------------------------------------- qeydiyyat və giriş
    [Fact(DisplayName = "Qeydiyyat -> giriş -> token ilə qorunan endpoint: tam axın işləyir")]
    public async Task Register_Login_UseToken_FullFlow()
    {
        var client = factory.CreateClient();
        var email = $"new-{Guid.NewGuid():N}@example.com";

        var register = await client.PostAsJsonAsync("/api/auth/register", new { email, password = ApiFactory.TestPassword });
        Assert.Equal(HttpStatusCode.Created, register.StatusCode);

        var login = await client.PostAsJsonAsync("/api/auth/login", new { email, password = ApiFactory.TestPassword });
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        var token = (await login.ReadAsync<TokenView>()).AccessToken;

        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync(Url)).StatusCode);
    }

    private sealed record TokenView(string AccessToken, DateTime ExpiresAtUtc);

    [Fact(DisplayName = "Eyni e-poçtla ikinci qeydiyyat -> 409")]
    public async Task DuplicateEmail_Returns409()
    {
        var client = factory.CreateClient();
        var email = $"dup-{Guid.NewGuid():N}@example.com";
        await client.PostAsJsonAsync("/api/auth/register", new { email, password = ApiFactory.TestPassword });

        var second = await client.PostAsJsonAsync("/api/auth/register", new { email = email.ToUpperInvariant(), password = ApiFactory.TestPassword });

        Assert.Equal(HttpStatusCode.Conflict, second.StatusCode);
    }

    [Fact(DisplayName = "Parol bazada açıq mətnlə deyil, heş şəklində saxlanılır")]
    public async Task Password_IsStoredHashed()
    {
        var client = factory.CreateClient();
        var email = $"hash-{Guid.NewGuid():N}@example.com";
        await client.PostAsJsonAsync("/api/auth/register", new { email, password = ApiFactory.TestPassword });

        var stored = await factory.WithDbAsync(db => db.Users.Where(u => u.Email == email).Select(u => u.PasswordHash).SingleAsync());

        Assert.DoesNotContain(ApiFactory.TestPassword, stored);
        Assert.True(stored.Length > 60);
    }

    [Fact(DisplayName = "MÜDAFİƏ (user enumeration): mövcud olmayan e-poçt və səhv parol EYNİ cavabı verir")]
    public async Task Login_UnknownEmail_And_WrongPassword_LookTheSame()
    {
        var user = await factory.CreateUserAsync();
        var client = factory.CreateClient();

        var wrongPassword = await client.PostAsJsonAsync("/api/auth/login", new { email = user.Email, password = "Wrong-Passw0rd-Value" });
        var unknownEmail = await client.PostAsJsonAsync("/api/auth/login", new { email = $"nobody-{Guid.NewGuid():N}@example.com", password = "Wrong-Passw0rd-Value" });

        Assert.Equal(HttpStatusCode.Unauthorized, wrongPassword.StatusCode);
        Assert.Equal(wrongPassword.StatusCode, unknownEmail.StatusCode);
        Assert.Equal(await wrongPassword.Content.ReadAsStringAsync().ContinueWith(t => StripTrace(t.Result)),
                     await unknownEmail.Content.ReadAsStringAsync().ContinueWith(t => StripTrace(t.Result)));
    }

    /// <summary>traceId hər sorğuda fərqlidir; müqayisə üçün çıxarılır.</summary>
    private static string StripTrace(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var parts = doc.RootElement.EnumerateObject().Where(p => p.Name != "traceId").Select(p => $"{p.Name}={p.Value}");
        return string.Join(";", parts);
    }
}
