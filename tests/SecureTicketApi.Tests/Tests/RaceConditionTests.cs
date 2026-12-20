using System.Net;
using System.Net.Http.Json;
using SecureTicketApi.Domain;
using SecureTicketApi.Tests.Infrastructure;
using Xunit;

namespace SecureTicketApi.Tests.Tests;

/// <summary>
/// Mövzuya aid əsas təhlükə: Race Condition / TOCTOU / atomar rezervasiya.
/// Praktiki nümunə (tapşırıqdan): iki istifadəçi eyni anda A12 yerini rezerv edir -> yalnız biri uğurlu olmalıdır.
/// </summary>
[Trait("Threat", "Race Condition / TOCTOU")]
public class RaceConditionTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    /// <summary>Bütün sorğuları eyni anda buraxmaq üçün "start siqnalı" ilə paralel icra.</summary>
    private static async Task<T[]> RunSimultaneouslyAsync<T>(IEnumerable<Func<Task<T>>> actions)
    {
        var gate = new TaskCompletionSource();
        var tasks = actions.Select(async action => { await gate.Task; return await action(); }).ToList();
        gate.SetResult();
        return await Task.WhenAll(tasks);
    }

    [Fact(DisplayName = "ZƏİFLİK: iki istifadəçi A12-ni eyni anda rezerv edir -> hər ikisi uğurlu olur (ikiqat satış)")]
    public async Task Vulnerable_TwoUsersSameSeat_BothSucceed()
    {
        var (_, seats) = await factory.CreateEventAsync(rows: 2, seatsPerRow: 12);
        var seatId = seats["A12"];
        var alice = await factory.CreateUserAsync();
        var bob = await factory.CreateUserAsync();

        var responses = await RunSimultaneouslyAsync(new[]
        {
            () => alice.Client.PostAsJsonAsync("/lab/vulnerable/reservations", new { seatId }),
            () => bob.Client.PostAsJsonAsync("/lab/vulnerable/reservations", new { seatId })
        });

        // Problem sübut olunur: iki rezervasiya eyni yer üçün yaradılıb
        Assert.All(responses, r => Assert.Equal(HttpStatusCode.Created, r.StatusCode));
        Assert.Equal(2, await factory.CountActiveReservationsAsync(seatId));
    }

    [Fact(DisplayName = "MÜDAFİƏ: iki istifadəçi A12-ni eyni anda rezerv edir -> yalnız biri uğurlu olur")]
    public async Task Secure_TwoUsersSameSeat_OnlyOneSucceeds()
    {
        var (_, seats) = await factory.CreateEventAsync(rows: 2, seatsPerRow: 12);
        var seatId = seats["A12"];
        var alice = await factory.CreateUserAsync();
        var bob = await factory.CreateUserAsync();

        var responses = await RunSimultaneouslyAsync(new[]
        {
            () => alice.ReserveAsync(seatId),
            () => bob.ReserveAsync(seatId)
        });

        Assert.Single(responses, r => r.StatusCode == HttpStatusCode.Created);
        var loser = Assert.Single(responses, r => r.StatusCode == HttpStatusCode.Conflict);
        Assert.Equal("seat_unavailable", await loser.ErrorCodeAsync());
        Assert.Equal(1, await factory.CountActiveReservationsAsync(seatId));
    }

    [Fact(DisplayName = "MÜDAFİƏ: 20 istifadəçi eyni yeri eyni anda tutmağa çalışır -> düz 1 qalib")]
    public async Task Secure_TwentyUsersSameSeat_ExactlyOneWinner()
    {
        var (_, seats) = await factory.CreateEventAsync();
        var seatId = seats["A1"];
        var users = new List<TestUser>();
        for (var i = 0; i < 20; i++) users.Add(await factory.CreateUserAsync());

        var responses = await RunSimultaneouslyAsync(users.Select(u => (Func<Task<HttpResponseMessage>>)(() => u.ReserveAsync(seatId))));

        Assert.Equal(1, responses.Count(r => r.StatusCode == HttpStatusCode.Created));
        Assert.Equal(19, responses.Count(r => r.StatusCode == HttpStatusCode.Conflict));
        Assert.Equal(1, await factory.CountActiveReservationsAsync(seatId));
    }

    [Fact(DisplayName = "ZƏİFLİK: bir istifadəçi 10 paralel sorğu ilə 10 yer tutur (limit yoxdur)")]
    public async Task Vulnerable_OneUserTenParallel_HoldsTenSeats()
    {
        var (_, seats) = await factory.CreateEventAsync();
        var attacker = await factory.CreateUserAsync();
        var targets = seats.Values.Take(10).ToList();

        var responses = await RunSimultaneouslyAsync(targets.Select(id =>
            (Func<Task<HttpResponseMessage>>)(() => attacker.Client.PostAsJsonAsync("/lab/vulnerable/reservations", new { seatId = id }))));

        Assert.All(responses, r => Assert.Equal(HttpStatusCode.Created, r.StatusCode));
        var held = await factory.WithDbAsync(db => Task.FromResult(db.Reservations.Count(r => r.UserId == attacker.Id && r.Status == ReservationStatus.Pending)));
        Assert.Equal(10, held);
    }

    [Fact(DisplayName = "MÜDAFİƏ: bir istifadəçi 10 paralel sorğu göndərsə də yalnız 4 yer tuta bilir")]
    public async Task Secure_OneUserTenParallel_HoldsOnlyLimit()
    {
        var (_, seats) = await factory.CreateEventAsync();
        var attacker = await factory.CreateUserAsync();
        var targets = seats.Values.Take(10).ToList();

        var responses = await RunSimultaneouslyAsync(targets.Select(id =>
            (Func<Task<HttpResponseMessage>>)(() => attacker.ReserveAsync(id))));

        Assert.Equal(4, responses.Count(r => r.StatusCode == HttpStatusCode.Created));
        var rejected = responses.Where(r => r.StatusCode == HttpStatusCode.Conflict).ToList();
        Assert.Equal(6, rejected.Count);
        foreach (var r in rejected) Assert.Equal("too_many_active_holds", await r.ErrorCodeAsync());
    }

    [Fact(DisplayName = "MÜDAFİƏ: limitə çatan istifadəçi rezervasiyanı ləğv edəndən sonra yenidən yer tuta bilir")]
    public async Task Secure_AfterCancel_UserCanReserveAgain()
    {
        var (_, seats) = await factory.CreateEventAsync();
        var user = await factory.CreateUserAsync();
        var ids = new List<Guid>();
        foreach (var seat in seats.Values.Take(4)) ids.Add(await user.ReserveOkAsync(seat));

        var fifth = await user.ReserveAsync(seats.Values.Skip(4).First());
        Assert.Equal(HttpStatusCode.Conflict, fifth.StatusCode);

        var cancel = await user.PostEmptyAsync($"/api/reservations/{ids[0]}/cancel");
        Assert.Equal(HttpStatusCode.OK, cancel.StatusCode);

        var again = await user.ReserveAsync(seats.Values.Skip(4).First());
        Assert.Equal(HttpStatusCode.Created, again.StatusCode);
    }
}
