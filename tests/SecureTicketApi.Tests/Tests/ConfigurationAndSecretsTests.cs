using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using SecureTicketApi.Domain;
using SecureTicketApi.Tests.Infrastructure;
using Xunit;

namespace SecureTicketApi.Tests.Tests;

[Trait("Threat", "Secrets / Configuration")]
public class ConfigurationAndSecretsTests
{
    private static string FindApiFile(string relative)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SecureTicketApi.sln")) &&
               !File.Exists(Path.Combine(dir.FullName, "SecureTicketApi.slnx")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return Path.Combine(dir!.FullName, "src", "SecureTicketApi", relative);
    }

    [Fact(DisplayName = "appsettings.json-da məxfi məlumat yoxdur (JWT açarı, bağlantı sətri, parol)")]
    public void AppSettings_ContainsNoSecrets()
    {
        var text = File.ReadAllText(FindApiFile("appsettings.json"));
        using var doc = JsonDocument.Parse(text);

        Assert.False(doc.RootElement.TryGetProperty("ConnectionStrings", out _));
        Assert.False(doc.RootElement.GetProperty("Jwt").TryGetProperty("Key", out _));
        Assert.DoesNotContain("password", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Seed", text);
    }

    [Fact(DisplayName = "Mənbə kodunda sərt kodlanmış açar və parol yoxdur")]
    public void SourceCode_ContainsNoHardcodedSecrets()
    {
        var root = Path.GetDirectoryName(FindApiFile("Program.cs"))!;
        var offenders = Directory.EnumerateFiles(root, "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}") &&
                        !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}") &&
                        !f.Contains($"{Path.DirectorySeparatorChar}Migrations{Path.DirectorySeparatorChar}"))
            .Where(f =>
            {
                var content = File.ReadAllText(f);
                return content.Contains("Password=", StringComparison.OrdinalIgnoreCase) ||
                       content.Contains("Host=localhost", StringComparison.OrdinalIgnoreCase);
            })
            .ToList();

        Assert.Empty(offenders);
    }

    [Fact(DisplayName = "JWT açarı verilməyibsə tətbiq işə düşmür (fail fast)")]
    public void MissingJwtKey_StopsStartup()
    {
        using var factory = new MissingKeyFactory();
        var ex = Assert.ThrowsAny<Exception>(() => factory.CreateClient());
        Assert.Contains("Jwt:Key", ex.ToString());
    }

    [Fact(DisplayName = "JWT açarı çox qısadırsa (<32 bayt) tətbiq işə düşmür")]
    public void WeakJwtKey_StopsStartup()
    {
        using var factory = new WeakKeyFactory();
        var ex = Assert.ThrowsAny<Exception>(() => factory.CreateClient());
        Assert.Contains("Jwt:Key", ex.ToString());
    }

    [Fact(DisplayName = "Lab endpointləri standart olaraq söndürülüb (404)")]
    public async Task LabEndpoints_AreDisabledByDefault()
    {
        using var factory = new LabDisabledFactory();
        var user = await factory.CreateUserAsync();

        var response = await user.Client.GetAsync("/lab/vulnerable/crash");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact(DisplayName = "Production mühitində Lab:Enabled=true olarsa tətbiq işə düşmür")]
    public void LabEnabledInProduction_StopsStartup()
    {
        using var factory = new ProductionLabFactory();
        var ex = Assert.ThrowsAny<Exception>(() => factory.CreateClient());
        Assert.Contains("Lab:Enabled", ex.ToString());
    }
}

[Trait("Threat", "Documentation / OpenAPI")]
public class SwaggerTests(SwaggerFactory factory) : IClassFixture<SwaggerFactory>
{
    [Fact(DisplayName = "Swagger/OpenAPI sənədi yaranır və JWT (Bearer) təhlükəsizlik sxemini təsvir edir")]
    public async Task OpenApiDocument_ContainsEndpointsAndBearerScheme()
    {
        var response = await factory.CreateClient().GetAsync("/swagger/v1/swagger.json");
        var json = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("/api/reservations", json);
        Assert.Contains("/api/reservations/{id}/confirm", json);
        Assert.Contains("\"scheme\": \"bearer\"", json);
    }
}

/// <summary>Adi (müsbət) ssenari: bütün əməliyyatlar birlikdə düzgün işləyir.</summary>
[Trait("Threat", "Functional")]
public class FunctionalFlowTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private sealed record SeatView(Guid Id, string Label, bool IsAvailable);

    [Fact(DisplayName = "Tam axın: tədbir yarat -> boş yerlər -> rezerv et -> təsdiqlə -> ləğv et")]
    public async Task FullBookingFlow()
    {
        var admin = await factory.CreateUserAsync(UserRole.Admin);
        var user = await factory.CreateUserAsync();

        // 1) Administrator tədbir yaradır
        var created = await admin.Client.PostAsJsonAsync("/api/events",
            new { name = "Jazz night", venue = "Philharmonic", startsAtUtc = DateTime.UtcNow.AddDays(20), rowCount = 2, seatsPerRow = 12 });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var eventId = (await created.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();

        // 2) İstifadəçi boş yerlərə baxır
        var seats = await user.Client.GetFromJsonAsync<List<SeatView>>($"/api/events/{eventId}/seats?onlyAvailable=true");
        Assert.Equal(24, seats!.Count);
        var a12 = seats.Single(s => s.Label == "A12");

        // 3) Rezerv edir -> yer artıq boş görünmür
        var reservationId = await user.ReserveOkAsync(a12.Id);
        var after = await user.Client.GetFromJsonAsync<List<SeatView>>($"/api/events/{eventId}/seats?onlyAvailable=true");
        Assert.Equal(23, after!.Count);
        Assert.DoesNotContain(after, s => s.Label == "A12");

        // 4) Təsdiqləyir
        var confirm = await user.PostEmptyAsync($"/api/reservations/{reservationId}/confirm");
        Assert.Equal(HttpStatusCode.OK, confirm.StatusCode);
        Assert.Equal("Confirmed", (await confirm.ReadAsync<TestHelpers.ReservationView>()).Status);

        // 5) Ləğv edir -> yer yenidən boşdur
        var cancel = await user.PostEmptyAsync($"/api/reservations/{reservationId}/cancel");
        Assert.Equal("Cancelled", (await cancel.ReadAsync<TestHelpers.ReservationView>()).Status);
        var final = await user.Client.GetFromJsonAsync<List<SeatView>>($"/api/events/{eventId}/seats?onlyAvailable=true");
        Assert.Equal(24, final!.Count);
    }

    [Fact(DisplayName = "Siyahı: öz rezervasiyalar səhifələnərək qaytarılır")]
    public async Task ListMine_IsPaged()
    {
        var (_, seats) = await factory.CreateEventAsync();
        var user = await factory.CreateUserAsync();
        foreach (var seat in seats.Values.Take(3)) await user.ReserveOkAsync(seat);

        var page = await user.Client.GetFromJsonAsync<JsonElement>("/api/reservations?page=1&pageSize=2");

        Assert.Equal(2, page.GetProperty("items").GetArrayLength());
        Assert.Equal(3, page.GetProperty("totalCount").GetInt32());
    }
}
