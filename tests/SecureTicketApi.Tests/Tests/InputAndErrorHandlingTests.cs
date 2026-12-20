using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using SecureTicketApi.Domain;
using SecureTicketApi.Tests.Infrastructure;
using Xunit;

namespace SecureTicketApi.Tests.Tests;

[Trait("Threat", "Mass Assignment / Privilege Escalation")]
public class MassAssignmentTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    [Fact(DisplayName = "ZƏİFLİK (Mass Assignment): qeydiyyatda role=Admin göndərən hücumçu administrator olur")]
    public async Task Vulnerable_Register_AllowsChoosingAdminRole()
    {
        var client = factory.CreateClient();
        var email = $"evil-{Guid.NewGuid():N}@example.com";

        var response = await client.PostAsJsonAsync("/lab/vulnerable/auth/register",
            new { email, password = ApiFactory.TestPassword, role = "Admin" });

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var role = await factory.WithDbAsync(db => db.Users.Where(u => u.Email == email).Select(u => u.Role).SingleAsync());
        Assert.Equal(UserRole.Admin, role);   // ixtiyari şəxs administrator oldu
    }

    [Fact(DisplayName = "MÜDAFİƏ: qeydiyyat sorğusuna əlavə 'role' sahəsi qoşulsa sorğu rədd edilir, istifadəçi yaradılmır")]
    public async Task Secure_Register_RejectsUnknownRoleField()
    {
        var client = factory.CreateClient();
        var email = $"evil2-{Guid.NewGuid():N}@example.com";

        var response = await client.PostAsJsonAsync("/api/auth/register",
            new { email, password = ApiFactory.TestPassword, role = "Admin" });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.False(await factory.WithDbAsync(db => db.Users.AnyAsync(u => u.Email == email)));
    }

    [Fact(DisplayName = "MÜDAFİƏ: adi qeydiyyat həmişə 'User' rolu ilə yaradılır")]
    public async Task Secure_Register_AlwaysCreatesNormalUser()
    {
        var client = factory.CreateClient();
        var email = $"normal-{Guid.NewGuid():N}@example.com";

        await client.PostAsJsonAsync("/api/auth/register", new { email, password = ApiFactory.TestPassword });

        var role = await factory.WithDbAsync(db => db.Users.Where(u => u.Email == email).Select(u => u.Role).SingleAsync());
        Assert.Equal(UserRole.User, role);
    }

    [Fact(DisplayName = "MÜDAFİƏ: rezervasiya sorğusuna userId/status/expiresAtUtc qoşmaq olmur (400)")]
    public async Task Secure_Reserve_RejectsInternalFields()
    {
        var (_, seats) = await factory.CreateEventAsync();
        var attacker = await factory.CreateUserAsync();
        var victim = await factory.CreateUserAsync();
        var seatId = seats["A1"];

        var response = await attacker.Client.PostAsJsonAsync("/api/reservations",
            new { seatId, userId = victim.Id, status = "Confirmed", expiresAtUtc = DateTime.UtcNow.AddYears(10) });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(0, await factory.CountActiveReservationsAsync(seatId));
    }

    [Fact(DisplayName = "MÜDAFİƏ: rezervasiyanın sahibi, statusu və bitmə vaxtı serverdə təyin olunur")]
    public async Task Secure_Reserve_OwnerStatusAndExpiryAreServerControlled()
    {
        var (_, seats) = await factory.CreateEventAsync();
        var user = await factory.CreateUserAsync();

        var reservationId = await user.ReserveOkAsync(seats["A1"]);

        var reservation = await factory.WithDbAsync(async db => await db.Reservations.FindAsync(reservationId));
        Assert.Equal(user.Id, reservation!.UserId);
        Assert.Equal(ReservationStatus.Pending, reservation.Status);
        Assert.Equal(TimeSpan.FromMinutes(10), reservation.ExpiresAtUtc - reservation.CreatedAtUtc);
    }

    [Fact(DisplayName = "MÜDAFİƏ: seat siyahısı başqasının kimliyini göstərmir (yalnız IsAvailable)")]
    public async Task Secure_SeatList_DoesNotLeakOtherUsers()
    {
        var (eventId, seats) = await factory.CreateEventAsync();
        var holder = await factory.CreateUserAsync();
        var viewer = await factory.CreateUserAsync();
        await holder.ReserveOkAsync(seats["A1"]);

        var json = await (await viewer.Client.GetAsync($"/api/events/{eventId}/seats")).Content.ReadAsStringAsync();

        Assert.DoesNotContain(holder.Id.ToString(), json);
        Assert.DoesNotContain("heldBy", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("reservationId", json, StringComparison.OrdinalIgnoreCase);
    }
}

[Trait("Threat", "Input validation")]
public class ValidationTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    [Theory(DisplayName = "Qeydiyyat: yanlış verilənlər rədd edilir (400)")]
    [InlineData("not-an-email", "Str0ng-Test-Passw0rd!")]
    [InlineData("a@example.com", "short1A")]                    // 12 simvoldan qısa
    [InlineData("a@example.com", "alllowercase12345")]          // böyük hərf yoxdur
    [InlineData("a@example.com", "ALLUPPERCASE12345")]          // kiçik hərf yoxdur
    [InlineData("a@example.com", "NoDigitsInThisPassword")]     // rəqəm yoxdur
    [InlineData("", "Str0ng-Test-Passw0rd!")]
    public async Task Register_InvalidInput_Returns400(string email, string password)
    {
        var response = await factory.CreateClient().PostAsJsonAsync("/api/auth/register", new { email, password });
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact(DisplayName = "Rezervasiya: boş (Guid.Empty) seatId rədd edilir (400)")]
    public async Task Reserve_EmptySeatId_Returns400()
    {
        var user = await factory.CreateUserAsync();
        var response = await user.Client.PostAsJsonAsync("/api/reservations", new { seatId = Guid.Empty });
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact(DisplayName = "Rezervasiya: mövcud olmayan yer -> 404")]
    public async Task Reserve_UnknownSeat_Returns404()
    {
        var user = await factory.CreateUserAsync();
        var response = await user.ReserveAsync(Guid.NewGuid());
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact(DisplayName = "Rezervasiya: yanlış formatlı JSON və yanlış tip rədd edilir (400)")]
    public async Task Reserve_MalformedBody_Returns400()
    {
        var user = await factory.CreateUserAsync();

        var broken = await user.Client.PostAsync("/api/reservations", new StringContent("{ not json", System.Text.Encoding.UTF8, "application/json"));
        var wrongType = await user.Client.PostAsync("/api/reservations", new StringContent("{\"seatId\": 12345}", System.Text.Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.BadRequest, broken.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, wrongType.StatusCode);
    }

    [Theory(DisplayName = "Səhifələmə: həddindən böyük və ya yanlış parametrlər rədd edilir (400)")]
    [InlineData("page=0&pageSize=10")]
    [InlineData("page=1&pageSize=1000")]
    [InlineData("page=-5&pageSize=10")]
    public async Task Paging_InvalidValues_Return400(string query)
    {
        var user = await factory.CreateUserAsync();
        Assert.Equal(HttpStatusCode.BadRequest, (await user.Client.GetAsync($"/api/reservations?{query}")).StatusCode);
    }

    [Fact(DisplayName = "Tədbir: keçmiş tarix və həddindən uzun ad rədd edilir (400)")]
    public async Task CreateEvent_InvalidFields_Return400()
    {
        var admin = await factory.CreateUserAsync(UserRole.Admin);

        var past = await admin.Client.PostAsJsonAsync("/api/events",
            new { name = "Old", venue = "Hall", startsAtUtc = DateTime.UtcNow.AddDays(-1), rowCount = 1, seatsPerRow = 1 });
        var longName = await admin.Client.PostAsJsonAsync("/api/events",
            new { name = new string('x', 500), venue = "Hall", startsAtUtc = DateTime.UtcNow.AddDays(5), rowCount = 1, seatsPerRow = 1 });

        Assert.Equal(HttpStatusCode.BadRequest, past.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, longName.StatusCode);
    }

    [Fact(DisplayName = "Cavablarda istifadəçi və təhlükəsizlik başlıqları: nosniff, DENY, no-store")]
    public async Task Responses_ContainSecurityHeaders()
    {
        var user = await factory.CreateUserAsync();
        var response = await user.Client.GetAsync("/api/reservations");

        Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("DENY", response.Headers.GetValues("X-Frame-Options").Single());
        Assert.Equal("no-store", response.Headers.GetValues("Cache-Control").Single());
    }
}

[Trait("Threat", "Information Disclosure (errors, logs)")]
public class ErrorHandlingAndLoggingTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    [Fact(DisplayName = "ZƏİFLİK: zəif endpoint xəta zamanı stack trace və SQL mətnini istifadəçiyə göstərir")]
    public async Task Vulnerable_Crash_LeaksInternals()
    {
        var user = await factory.CreateUserAsync();

        var response = await user.Client.GetAsync("/lab/vulnerable/crash");
        var body = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Contains("table_that_does_not_exist", body);   // SQL / sxem detalı
        Assert.Contains("Npgsql", body);                      // istifadə olunan texnologiya
        Assert.Contains("   at ", body);                      // stack trace
    }

    [Theory(DisplayName = "MÜDAFİƏ: yanlış JSON və naməlum sahə cavabı daxili .NET tip adlarını və parser detallarını göstərmir")]
    [InlineData("{bu json deyil")]
    [InlineData("{\"email\":\"x@example.test\",\"password\":\"Str0ng-Password-123\",\"role\":\"Admin\"}")]
    public async Task Secure_MalformedRequest_DoesNotLeakInternalDetails(string json)
    {
        var client = factory.CreateClient();

        var response = await client.PostAsync("/api/auth/register", new StringContent(json, System.Text.Encoding.UTF8, "application/json"));
        var body = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.DoesNotContain("SecureTicketApi", body);        // daxili namespace / sinif adı
        Assert.DoesNotContain("RegisterRequest", body);
        Assert.DoesNotContain(".NET", body);
        Assert.DoesNotContain("LineNumber", body);             // JSON parser-in daxili mesajı
        Assert.DoesNotContain("BytePositionInLine", body);
    }

    [Fact(DisplayName = "MÜDAFİƏ: eyni xəta zamanı istifadəçi yalnız ümumi mesaj və traceId görür")]
    public async Task Secure_Crash_HidesInternals()
    {
        var user = await factory.CreateUserAsync();

        var response = await user.Client.GetAsync("/lab/secure/crash");
        var body = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Contains("internal_error", body);
        Assert.Contains("traceId", body);
        Assert.DoesNotContain("table_that_does_not_exist", body);
        Assert.DoesNotContain("Npgsql", body);
        Assert.DoesNotContain("   at ", body);
        Assert.DoesNotContain("Exception", body);
    }

    [Fact(DisplayName = "MÜDAFİƏ: xəta server jurnalına yazılır (araşdırma üçün), istifadəçiyə yox")]
    public async Task Secure_Crash_IsLoggedServerSide()
    {
        var user = await factory.CreateUserAsync();
        await user.Client.GetAsync("/lab/secure/crash");

        Assert.Contains(factory.Logs.Snapshot(), m => m.Contains("Unhandled exception") && m.Contains("table_that_does_not_exist"));
    }

    [Fact(DisplayName = "MÜDAFİƏ: parol, JWT token və tam e-poçt jurnala yazılmır; uğursuz giriş maskalı e-poçtla qeyd olunur")]
    public async Task Logs_DoNotContainSecrets()
    {
        var client = factory.CreateClient();
        var email = $"logcheck-{Guid.NewGuid():N}@example.com";
        const string password = "Sup3r-Secret-Passw0rd!";

        await client.PostAsJsonAsync("/api/auth/register", new { email, password });
        var login = await client.PostAsJsonAsync("/api/auth/login", new { email, password });
        var token = (await login.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("accessToken").GetString()!;
        await client.PostAsJsonAsync("/api/auth/login", new { email, password = "Wrong-Passw0rd-123" });   // uğursuz cəhd

        var logs = factory.Logs.Snapshot();
        Assert.DoesNotContain(logs, m => m.Contains(password));
        Assert.DoesNotContain(logs, m => m.Contains("Wrong-Passw0rd-123"));
        Assert.DoesNotContain(logs, m => m.Contains(token));
        Assert.DoesNotContain(logs, m => m.Contains(email));
        Assert.Contains(logs, m => m.Contains("Failed login attempt") && m.Contains("l***@***"));
    }

    [Fact(DisplayName = "MÜDAFİƏ: log forging - e-poçtdakı yeni sətir simvolları jurnala keçmir")]
    public async Task Logs_NewlineInEmail_IsNotForged()
    {
        var client = factory.CreateClient();
        await client.PostAsJsonAsync("/api/auth/login", new { email = "\nFAKE LOG LINE: admin logged in", password = "Wrong-Passw0rd-123" });

        var logs = factory.Logs.Snapshot();
        Assert.DoesNotContain(logs, m => m.Contains("FAKE LOG LINE"));
    }
}
