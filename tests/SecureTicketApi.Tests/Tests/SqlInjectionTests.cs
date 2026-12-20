using System.Net;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using SecureTicketApi.Tests.Infrastructure;
using Xunit;

namespace SecureTicketApi.Tests.Tests;

[Trait("Threat", "SQL Injection")]
public class SqlInjectionTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private const string BooleanPayload = "' OR '1'='1";
    private const string UnionPayload = "' UNION SELECT \"Email\" AS \"Value\" FROM \"Users\" --";

    private static string Enc(string value) => Uri.EscapeDataString(value);

    [Fact(DisplayName = "ZƏİFLİK: ' OR '1'='1 ilə axtarış yalnız 1 yer əvəzinə bazadakı BÜTÜN tədbirlərin bütün yerlərini qaytarır")]
    public async Task Vulnerable_BooleanInjection_ReturnsAllSeats()
    {
        var (eventId, _) = await factory.CreateEventAsync(rows: 2, seatsPerRow: 10);
        var user = await factory.CreateUserAsync();

        var normal = await user.Client.GetFromJsonAsync<string[]>($"/lab/vulnerable/events/{eventId}/seats/search?label=A1");
        var attack = await user.Client.GetFromJsonAsync<string[]>($"/lab/vulnerable/events/{eventId}/seats/search?label={Enc(BooleanPayload)}");

        // Hücum "EventId" süzgəcini də keçir: SQL-də AND, OR-dan güclüdür, ona görə şərt "həmişə doğru" olur.
        var totalSeatsInDatabase = await factory.WithDbAsync(db => db.Seats.CountAsync());

        Assert.Single(normal!);                          // normal axtarış: yalnız 1 yer
        Assert.True(attack!.Length > 20);                // bu tədbirin öz 20 yerindən də çox qayıtdı
        Assert.Equal(totalSeatsInDatabase, attack.Length); // yəni bazadakı bütün tədbirlərin bütün yerləri sızdı
    }

    [Fact(DisplayName = "ZƏİFLİK: UNION hücumu ilə istifadəçilərin e-poçt ünvanları oğurlanır")]
    public async Task Vulnerable_UnionInjection_LeaksUserEmails()
    {
        var (eventId, _) = await factory.CreateEventAsync();
        var victim = await factory.CreateUserAsync();
        var attacker = await factory.CreateUserAsync();

        var result = await attacker.Client.GetFromJsonAsync<string[]>($"/lab/vulnerable/events/{eventId}/seats/search?label={Enc(UnionPayload)}");

        Assert.Contains(victim.Email, result!);   // başqa cədvəlin məlumatı ("Users") əldə edildi
    }

    [Theory(DisplayName = "MÜDAFİƏ: təhlükəli axtarış mətnləri doğrulama səviyyəsində rədd edilir (400)")]
    [InlineData("' OR '1'='1")]
    [InlineData("' UNION SELECT \"Email\" AS \"Value\" FROM \"Users\" --")]
    [InlineData("A1; DROP TABLE \"Seats\"")]
    [InlineData("A1' --")]
    public async Task Secure_MaliciousLabel_IsRejected(string payload)
    {
        var (eventId, _) = await factory.CreateEventAsync();
        var user = await factory.CreateUserAsync();

        var response = await user.Client.GetAsync($"/api/events/{eventId}/seats?label={Enc(payload)}");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact(DisplayName = "MÜDAFİƏ: doğrulamadan keçən dəyər də parametr kimi göndərilir; normal axtarış düzgün işləyir")]
    public async Task Secure_ValidLabel_ReturnsExactlyOneSeat_AndDataIsIntact()
    {
        var (eventId, _) = await factory.CreateEventAsync(rows: 2, seatsPerRow: 10);
        var user = await factory.CreateUserAsync();

        var found = await user.Client.GetFromJsonAsync<List<SeatView>>($"/api/events/{eventId}/seats?label=B7");
        var none = await user.Client.GetFromJsonAsync<List<SeatView>>($"/api/events/{eventId}/seats?label=Z999");

        Assert.Single(found!);
        Assert.Equal("B7", found![0].Label);
        Assert.Empty(none!);

        var seatCount = await factory.WithDbAsync(db => db.Seats.CountAsync(s => s.EventId == eventId));
        Assert.Equal(20, seatCount);
    }

    private sealed record SeatView(Guid Id, string Label, bool IsAvailable);
}
