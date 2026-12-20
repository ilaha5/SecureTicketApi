using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using SecureTicketApi.Data;
using SecureTicketApi.Domain;
using SecureTicketApi.Services;

namespace SecureTicketApi.Tests.Infrastructure;

/// <summary>Testdə istifadə olunan istifadəçi: öz HTTP klienti və JWT tokeni var.</summary>
public sealed class TestUser
{
    public required Guid Id { get; init; }
    public required string Email { get; init; }
    public required string Token { get; init; }
    public required HttpClient Client { get; init; }
}

public static class TestHelpers
{
    private static string? _cachedHash;

    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <summary>İstifadəçini birbaşa DB-yə yazır (sürətli) və token yaradır. Qeydiyyat/giriş endpointləri ayrıca test olunur.</summary>
    public static async Task<TestUser> CreateUserAsync(this ApiFactory factory, UserRole role = UserRole.User)
    {
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher<User>>();
        var tokens = scope.ServiceProvider.GetRequiredService<TokenService>();

        var user = new User
        {
            Email = $"{role.ToString().ToLowerInvariant()}-{Guid.NewGuid():N}@example.com",
            Role = role,
            CreatedAtUtc = DateTime.UtcNow
        };
        _cachedHash ??= hasher.HashPassword(user, ApiFactory.TestPassword);   // heşləmə bahalıdır, bir dəfə hesablanır
        user.PasswordHash = _cachedHash;
        db.Users.Add(user);
        await db.SaveChangesAsync();

        var (token, _) = tokens.Create(user);
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        return new TestUser { Id = user.Id, Email = user.Email, Token = token, Client = client };
    }

    /// <summary>Tədbir və yerləri birbaşa DB-də yaradır. Qaytarılan siyahı: yer nömrəsi -> yer id.</summary>
    public static async Task<(Guid EventId, Dictionary<string, Guid> Seats)> CreateEventAsync(
        this ApiFactory factory, int rows = 2, int seatsPerRow = 10, TimeSpan? startsIn = null)
    {
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();

        var admin = await factory.CreateUserAsync(UserRole.Admin);
        var ev = new TicketEvent
        {
            Name = "Test concert", Venue = "Test hall",
            StartsAtUtc = factory.Time.GetUtcNow().UtcDateTime + (startsIn ?? TimeSpan.FromDays(30)),
            CreatedByUserId = admin.Id, CreatedAtUtc = DateTime.UtcNow
        };
        for (var r = 0; r < rows; r++)
            for (var n = 1; n <= seatsPerRow; n++)
                ev.Seats.Add(new Seat { EventId = ev.Id, Label = $"{(char)('A' + r)}{n}" });

        db.Events.Add(ev);
        await db.SaveChangesAsync();
        return (ev.Id, ev.Seats.ToDictionary(s => s.Label, s => s.Id));
    }

    public static async Task<T> ReadAsync<T>(this HttpResponseMessage response)
        => (await response.Content.ReadFromJsonAsync<T>(Json))!;

    public static async Task<string> ErrorCodeAsync(this HttpResponseMessage response)
    {
        var text = await response.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(text);
        return doc.RootElement.TryGetProperty("code", out var code) ? code.GetString() ?? "" : "";
    }

    public static Task<HttpResponseMessage> ReserveAsync(this TestUser user, Guid seatId)
        => user.Client.PostAsJsonAsync("/api/reservations", new { seatId });

    public static Task<HttpResponseMessage> PostEmptyAsync(this TestUser user, string url)
        => user.Client.PostAsync(url, content: null);

    public static async Task<Guid> ReserveOkAsync(this TestUser user, Guid seatId)
    {
        var response = await user.ReserveAsync(seatId);
        response.EnsureSuccessStatusCode();
        return (await response.ReadAsync<ReservationView>()).Id;
    }

    public sealed record ReservationView(Guid Id, Guid SeatId, string SeatLabel, string Status);

    // ---------------------------------------------------------------- DB yoxlama köməkçiləri
    public static async Task<T> WithDbAsync<T>(this ApiFactory factory, Func<AppDbContext, Task<T>> action)
    {
        using var scope = factory.Services.CreateScope();
        return await action(scope.ServiceProvider.GetRequiredService<AppDbContext>());
    }

    public static Task<int> CountActiveReservationsAsync(this ApiFactory factory, Guid seatId) =>
        factory.WithDbAsync(db => db.Reservations.CountAsync(r =>
            r.SeatId == seatId && (r.Status == ReservationStatus.Pending || r.Status == ReservationStatus.Confirmed)));

    // ---------------------------------------------------------------- JWT köməkçisi
    /// <summary>İstənilən açar və parametrlərlə imzalanmış token yaradır (hücumçu tokenlərini simulyasiya etmək üçün).</summary>
    public static string MakeToken(string signingKey, string issuer = "secure-ticket-api", string audience = "secure-ticket-clients",
        DateTime? expires = null, string role = "User", Guid? userId = null)
    {
        var now = DateTime.UtcNow;
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = issuer, Audience = audience,
            NotBefore = (expires ?? now.AddMinutes(10)).AddMinutes(-20),
            IssuedAt = (expires ?? now.AddMinutes(10)).AddMinutes(-20),
            Expires = expires ?? now.AddMinutes(10),
            Subject = new System.Security.Claims.ClaimsIdentity(new[]
            {
                new System.Security.Claims.Claim("sub", (userId ?? Guid.NewGuid()).ToString()),
                new System.Security.Claims.Claim("role", role)
            }),
            SigningCredentials = new SigningCredentials(new SymmetricSecurityKey(Encoding.UTF8.GetBytes(signingKey)), SecurityAlgorithms.HmacSha256)
        };
        return new JsonWebTokenHandler().CreateToken(descriptor);
    }

    public static string Base64Url(string text) => Convert.ToBase64String(Encoding.UTF8.GetBytes(text)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
