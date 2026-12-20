using System.Net;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using SecureTicketApi.Domain;
using SecureTicketApi.Tests.Infrastructure;
using Xunit;

namespace SecureTicketApi.Tests.Tests;

/// <summary>IDOR (başqasının resursuna identifikator ilə müraciət) və status keçidlərinin nəzarəti.</summary>
[Trait("Threat", "IDOR / Authorization")]
public class IdorTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private async Task<(TestUser Victim, TestUser Attacker, Guid ReservationId, Guid SeatId)> ArrangeAsync()
    {
        var (_, seats) = await factory.CreateEventAsync();
        var victim = await factory.CreateUserAsync();
        var attacker = await factory.CreateUserAsync();
        var seatId = seats["A1"];
        var reservationId = await victim.ReserveOkAsync(seatId);
        return (victim, attacker, reservationId, seatId);
    }

    [Fact(DisplayName = "ZƏİFLİK (IDOR): başqasının rezervasiyasının id-sini bilən hücumçu onu oxuya bilir")]
    public async Task Vulnerable_Get_OtherUsersReservation_IsReadable()
    {
        var (victim, attacker, reservationId, _) = await ArrangeAsync();

        var response = await attacker.Client.GetAsync($"/lab/vulnerable/reservations/{reservationId}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains(victim.Id.ToString(), body);   // qurbanın istifadəçi kimliyi də sızır
    }

    [Fact(DisplayName = "MÜDAFİƏ (IDOR): başqasının rezervasiyası 404 qaytarır, öz rezervasiyası oxunur")]
    public async Task Secure_Get_OtherUsersReservation_Returns404()
    {
        var (victim, attacker, reservationId, _) = await ArrangeAsync();

        Assert.Equal(HttpStatusCode.NotFound, (await attacker.Client.GetAsync($"/api/reservations/{reservationId}")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await victim.Client.GetAsync($"/api/reservations/{reservationId}")).StatusCode);
    }

    [Fact(DisplayName = "MÜDAFİƏ (IDOR): mövcud olmayan id ilə başqasının id-si EYNİ cavabı verir (404) - varlıq bilinmir")]
    public async Task Secure_OtherUsers_And_NonExistent_LookLikeTheSame()
    {
        var (_, attacker, reservationId, _) = await ArrangeAsync();

        var other = await attacker.Client.GetAsync($"/api/reservations/{reservationId}");
        var missing = await attacker.Client.GetAsync($"/api/reservations/{Guid.NewGuid()}");

        Assert.Equal(other.StatusCode, missing.StatusCode);
        Assert.Equal(await other.ErrorCodeAsync(), await missing.ErrorCodeAsync());
    }

    [Fact(DisplayName = "ZƏİFLİK: hücumçu qurbanın rezervasiyasını ləğv edir və yeri boşaldır")]
    public async Task Vulnerable_Cancel_OtherUsersReservation_Succeeds()
    {
        var (_, attacker, reservationId, seatId) = await ArrangeAsync();

        var response = await attacker.PostEmptyAsync($"/lab/vulnerable/reservations/{reservationId}/cancel");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var seat = await factory.WithDbAsync(async db => await db.Seats.FindAsync(seatId));
        Assert.Equal(SeatStatus.Available, seat!.Status);   // qurban yerini itirdi
    }

    [Fact(DisplayName = "MÜDAFİƏ: başqasının rezervasiyasını ləğv etmək olmur (404), yer qurbanda qalır")]
    public async Task Secure_Cancel_OtherUsersReservation_IsDenied()
    {
        var (victim, attacker, reservationId, seatId) = await ArrangeAsync();

        var response = await attacker.PostEmptyAsync($"/api/reservations/{reservationId}/cancel");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        var seat = await factory.WithDbAsync(async db => await db.Seats.FindAsync(seatId));
        Assert.Equal(SeatStatus.Held, seat!.Status);
        Assert.Equal(victim.Id, seat.HeldByUserId);
    }

    [Fact(DisplayName = "ZƏİFLİK: hücumçu qurbanın rezervasiyasını təsdiqləyir")]
    public async Task Vulnerable_Confirm_OtherUsersReservation_Succeeds()
    {
        var (_, attacker, reservationId, _) = await ArrangeAsync();

        var response = await attacker.PostEmptyAsync($"/lab/vulnerable/reservations/{reservationId}/confirm");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact(DisplayName = "MÜDAFİƏ: başqasının rezervasiyasını təsdiqləmək olmur (404), status dəyişmir")]
    public async Task Secure_Confirm_OtherUsersReservation_IsDenied()
    {
        var (victim, attacker, reservationId, _) = await ArrangeAsync();

        var response = await attacker.PostEmptyAsync($"/api/reservations/{reservationId}/confirm");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        var view = await (await victim.Client.GetAsync($"/api/reservations/{reservationId}")).ReadAsync<TestHelpers.ReservationView>();
        Assert.Equal("Pending", view.Status);
    }

    [Fact(DisplayName = "MÜDAFİƏ: istifadəçi yalnız öz rezervasiyalarını siyahıda görür")]
    public async Task Secure_List_ContainsOnlyOwnReservations()
    {
        var (victim, attacker, reservationId, _) = await ArrangeAsync();

        var mine = await (await attacker.Client.GetAsync("/api/reservations")).Content.ReadAsStringAsync();
        var victimList = await (await victim.Client.GetAsync("/api/reservations")).Content.ReadAsStringAsync();

        Assert.DoesNotContain(reservationId.ToString(), mine);
        Assert.Contains(reservationId.ToString(), victimList);
    }
}

/// <summary>Müddətin server tərəfindən idarə olunması və status keçidlərinə nəzarət.</summary>
[Trait("Threat", "Business Logic / Expiry / State transitions")]
public class ExpiryAndStatusTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private async Task<(TestUser User, Guid ReservationId, Guid SeatId)> ReservedAsync()
    {
        var (_, seats) = await factory.CreateEventAsync();
        var user = await factory.CreateUserAsync();
        var seatId = seats["A1"];
        return (user, await user.ReserveOkAsync(seatId), seatId);
    }

    [Fact(DisplayName = "ZƏİFLİK: müddəti bitmiş rezervasiya təsdiqlənir (müddət yoxlanılmır)")]
    public async Task Vulnerable_ExpiredReservation_CanBeConfirmed()
    {
        var (user, reservationId, _) = await ReservedAsync();
        factory.Time.Advance(TimeSpan.FromMinutes(11));

        var response = await user.PostEmptyAsync($"/lab/vulnerable/reservations/{reservationId}/confirm");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact(DisplayName = "MÜDAFİƏ: müddəti bitmiş rezervasiya təsdiqlənmir (server saatına görə)")]
    public async Task Secure_ExpiredReservation_CannotBeConfirmed()
    {
        var (user, reservationId, _) = await ReservedAsync();
        factory.Time.Advance(TimeSpan.FromMinutes(11));

        var response = await user.PostEmptyAsync($"/api/reservations/{reservationId}/confirm");

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal("reservation_expired", await response.ErrorCodeAsync());
        var view = await (await user.Client.GetAsync($"/api/reservations/{reservationId}")).ReadAsync<TestHelpers.ReservationView>();
        Assert.Equal("Expired", view.Status);
    }

    [Fact(DisplayName = "MÜDAFİƏ: müddət bitməmişdən əvvəl təsdiq uğurlu olur")]
    public async Task Secure_BeforeExpiry_ConfirmSucceeds()
    {
        var (user, reservationId, seatId) = await ReservedAsync();
        factory.Time.Advance(TimeSpan.FromMinutes(9));

        var response = await user.PostEmptyAsync($"/api/reservations/{reservationId}/confirm");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var seat = await factory.WithDbAsync(async db => await db.Seats.FindAsync(seatId));
        Assert.Equal(SeatStatus.Booked, seat!.Status);
    }

    [Fact(DisplayName = "MÜDAFİƏ: müddət bitəndən sonra yer başqasına açılır, köhnə sahib artıq təsdiqləyə bilmir")]
    public async Task Secure_AfterExpiry_SeatGoesToOthers_OldOwnerCannotConfirm()
    {
        var (_, seats) = await factory.CreateEventAsync();
        var first = await factory.CreateUserAsync();
        var second = await factory.CreateUserAsync();
        var seatId = seats["A1"];
        var firstReservation = await first.ReserveOkAsync(seatId);

        // Müddət bitməyib: ikinci istifadəçi yeri ala bilmir
        Assert.Equal(HttpStatusCode.Conflict, (await second.ReserveAsync(seatId)).StatusCode);

        factory.Time.Advance(TimeSpan.FromMinutes(11));
        var secondReservation = await second.ReserveOkAsync(seatId);   // indi mümkündür

        var late = await first.PostEmptyAsync($"/api/reservations/{firstReservation}/confirm");
        Assert.Equal(HttpStatusCode.Conflict, late.StatusCode);
        Assert.Equal("reservation_expired", await late.ErrorCodeAsync());
        Assert.Equal(HttpStatusCode.OK, (await second.PostEmptyAsync($"/api/reservations/{secondReservation}/confirm")).StatusCode);
    }

    [Fact(DisplayName = "MÜDAFİƏ: tədbir başlayıbsa rezervasiya edilmir")]
    public async Task Secure_EventAlreadyStarted_CannotReserve()
    {
        var (_, seats) = await factory.CreateEventAsync(startsIn: TimeSpan.FromHours(-1));
        var user = await factory.CreateUserAsync();

        var response = await user.ReserveAsync(seats["A1"]);

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal("event_started", await response.ErrorCodeAsync());
    }

    [Fact(DisplayName = "ZƏİFLİK: ləğv edilmiş rezervasiya yenidən təsdiqlənir (status keçidi yoxlanılmır)")]
    public async Task Vulnerable_CancelledReservation_CanBeConfirmed()
    {
        var (user, reservationId, _) = await ReservedAsync();
        await user.PostEmptyAsync($"/lab/vulnerable/reservations/{reservationId}/cancel");

        var response = await user.PostEmptyAsync($"/lab/vulnerable/reservations/{reservationId}/confirm");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact(DisplayName = "MÜDAFİƏ: ləğv edilmiş rezervasiya təsdiqlənmir (409)")]
    public async Task Secure_CancelledReservation_CannotBeConfirmed()
    {
        var (user, reservationId, _) = await ReservedAsync();
        Assert.Equal(HttpStatusCode.OK, (await user.PostEmptyAsync($"/api/reservations/{reservationId}/cancel")).StatusCode);

        var response = await user.PostEmptyAsync($"/api/reservations/{reservationId}/confirm");

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal("invalid_state_transition", await response.ErrorCodeAsync());
    }

    [Fact(DisplayName = "MÜDAFİƏ: eyni rezervasiya iki dəfə təsdiqlənmir və iki dəfə ləğv edilmir")]
    public async Task Secure_RepeatedActions_AreRejected()
    {
        var (user, reservationId, _) = await ReservedAsync();

        Assert.Equal(HttpStatusCode.OK, (await user.PostEmptyAsync($"/api/reservations/{reservationId}/confirm")).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await user.PostEmptyAsync($"/api/reservations/{reservationId}/confirm")).StatusCode);

        Assert.Equal(HttpStatusCode.OK, (await user.PostEmptyAsync($"/api/reservations/{reservationId}/cancel")).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await user.PostEmptyAsync($"/api/reservations/{reservationId}/cancel")).StatusCode);
    }

    [Fact(DisplayName = "MÜDAFİƏ: təsdiqlənmiş rezervasiya ləğv edilə bilər və yer yenidən boşalır")]
    public async Task Secure_CancelConfirmed_FreesTheSeat()
    {
        var (user, reservationId, seatId) = await ReservedAsync();
        await user.PostEmptyAsync($"/api/reservations/{reservationId}/confirm");

        var cancel = await user.PostEmptyAsync($"/api/reservations/{reservationId}/cancel");

        Assert.Equal(HttpStatusCode.OK, cancel.StatusCode);
        var other = await factory.CreateUserAsync();
        Assert.Equal(HttpStatusCode.Created, (await other.ReserveAsync(seatId)).StatusCode);
    }

    [Fact(DisplayName = "MÜDAFİƏ: təsdiqlənmiş (satılmış) yer başqası tərəfindən rezerv edilə bilmir")]
    public async Task Secure_BookedSeat_CannotBeReservedByOthers()
    {
        var (user, reservationId, seatId) = await ReservedAsync();
        await user.PostEmptyAsync($"/api/reservations/{reservationId}/confirm");
        factory.Time.Advance(TimeSpan.FromDays(1));   // vaxt keçsə də satılmış yer boşalmır
        var other = await factory.CreateUserAsync();

        var response = await other.ReserveAsync(seatId);

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
    }

    [Fact(DisplayName = "MÜDAFİƏ: arxa plan təmizləyicisi müddəti bitmiş tutmaları azad edir")]
    public async Task Cleaner_ReleasesExpiredHolds()
    {
        var (_, reservationId, seatId) = await ReservedAsync();
        factory.Time.Advance(TimeSpan.FromMinutes(11));
        var cleaner = factory.Services.GetService(typeof(SecureTicketApi.Services.ExpiredReservationCleaner)) as SecureTicketApi.Services.ExpiredReservationCleaner;

        var (seatsReleased, reservationsExpired) = await cleaner!.RunOnceAsync(CancellationToken.None);

        Assert.True(seatsReleased >= 1);
        Assert.True(reservationsExpired >= 1);
        var seat = await factory.WithDbAsync(async db => await db.Seats.FindAsync(seatId));
        Assert.Equal(SeatStatus.Available, seat!.Status);
        var reservation = await factory.WithDbAsync(async db => await db.Reservations.FindAsync(reservationId));
        Assert.Equal(ReservationStatus.Expired, reservation!.Status);
    }

    [Fact(DisplayName = "VERİLƏNLƏR BAZASI: yerin uyğunsuz vəziyyəti CHECK məhdudiyyəti ilə rədd edilir")]
    public async Task Database_CheckConstraint_RejectsInconsistentSeat()
    {
        var (_, seats) = await factory.CreateEventAsync();
        var seatId = seats["A2"];

        var ex = await Assert.ThrowsAnyAsync<Exception>(() => factory.WithDbAsync(async db =>
        {
            // "Held" olan yerin sahibi və bitmə vaxtı yoxdur: bu, qaydaları pozur
            await db.Database.ExecuteSqlInterpolatedAsync($"UPDATE \"Seats\" SET \"Status\" = 'Held' WHERE \"Id\" = {seatId}");
            return 0;
        }));

        Assert.Contains("CK_Seats_State", ex.ToString());
    }
}
