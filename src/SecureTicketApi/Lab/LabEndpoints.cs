using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using SecureTicketApi.Data;
using SecureTicketApi.Domain;
using SecureTicketApi.Infrastructure;

namespace SecureTicketApi.Lab;

// ===========================================================================
//  DİQQƏT: BU FAYLDAKI KOD QƏSDƏN ZƏİFDİR!
//
//  Tapşırıq tələb edir ki, hər təhlükəsizlik probleminin mövcudluğu test mühitində
//  praktik göstərilsin, sonra müdafiə tətbiq edilib problemin aradan qalxdığı sübut olunsun.
//  Bu endpointlər "əvvəl" vəziyyətini göstərir: təhlükəsiz endpointlərin zəif analoqlarıdır.
//
//  Qoruyucu tədbirlər:
//   * Yalnız Lab:Enabled=true olduqda xəritələnir (standart: false).
//   * Production mühitində Lab:Enabled=true olarsa tətbiq BAŞLAMIR (Program.cs).
//   * Hər zəif endpointin yanında nə səhv olduğu yazılıb.
// ===========================================================================
public static class LabEndpoints
{
    public sealed record VulnerableReserveRequest(Guid SeatId);

    /// <summary>"Mass assignment" nümunəsi: model birbaşa daxili sahələri (Role) də qəbul edir.</summary>
    public sealed class VulnerableRegisterModel
    {
        public string Email { get; set; } = "";
        public string Password { get; set; } = "";
        public UserRole Role { get; set; } = UserRole.User;   // ZƏİF: istifadəçi özü rol göndərə bilir
    }

    public static void MapLabEndpoints(this WebApplication app)
    {
        var lab = app.MapGroup("/lab").WithTags("LAB (intentionally vulnerable - education only)");

        // ------------------------------------------------------------------
        // 1) RACE CONDITION / TOCTOU: "yoxla, sonra yaz"
        // ------------------------------------------------------------------
        lab.MapPost("/vulnerable/reservations", async (
            VulnerableReserveRequest request, ClaimsPrincipal principal, AppDbContext db,
            TimeProvider time, IOptions<LabOptions> labOptions) =>
        {
            var userId = principal.GetUserId();
            var now = time.GetUtcNow().UtcDateTime;

            // YOXLA (Check): yer boşdurmu?
            var seat = await db.Seats.FirstOrDefaultAsync(s => s.Id == request.SeatId);
            if (seat is null) return Results.NotFound();

            var free = seat.Status == SeatStatus.Available ||
                       (seat.Status == SeatStatus.Held && seat.HoldExpiresAtUtc <= now);
            if (!free) return Results.Conflict(new { code = "seat_unavailable" });

            // Real sistemdə burada başqa işlər olur (ödəniş xidməti, əlavə sorğular). Bu "pəncərədə"
            // ikinci sorğu da eyni yeri "boş" görür. Süni gecikmə bu pəncərəni sabit göstərmək üçündür.
            await Task.Delay(labOptions.Value.DelayMs);

            // YAZ (Act): yoxlamadan sonra vəziyyət dəyişə bilərdi, amma biz yenidən yoxlamırıq.
            var reservationId = Guid.NewGuid();
            var expires = now.AddMinutes(10);
            seat.Status = SeatStatus.Held;
            seat.HeldByUserId = userId;
            seat.ReservationId = reservationId;
            seat.HoldExpiresAtUtc = expires;

            db.Reservations.Add(new Reservation
            {
                Id = reservationId, SeatId = seat.Id, UserId = userId,
                Status = ReservationStatus.Pending, CreatedAtUtc = now, ExpiresAtUtc = expires
            });
            await db.SaveChangesAsync();

            // ZƏİF: istifadəçi başına limit yoxdur, rate limiting yoxdur.
            return Results.Created($"/lab/vulnerable/reservations/{reservationId}", new { id = reservationId });
        });

        // ------------------------------------------------------------------
        // 2) IDOR: identifikatoru bilən hər kəs başqasının rezervasiyasını oxuyur
        // ------------------------------------------------------------------
        lab.MapGet("/vulnerable/reservations/{id:guid}", async (Guid id, AppDbContext db) =>
        {
            // ZƏİF: rezervasiyanın sahibi yoxlanılmır; üstəlik UserId də cavaba düşür.
            var r = await db.Reservations.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id);
            return r is null
                ? Results.NotFound()
                : Results.Ok(new { r.Id, r.SeatId, r.UserId, Status = r.Status.ToString(), r.ExpiresAtUtc });
        });

        // ------------------------------------------------------------------
        // 3) Müddət, sahiblik və status yoxlanılmadan təsdiq
        // ------------------------------------------------------------------
        lab.MapPost("/vulnerable/reservations/{id:guid}/confirm", async (Guid id, AppDbContext db, TimeProvider time) =>
        {
            var r = await db.Reservations.FirstOrDefaultAsync(x => x.Id == id);
            if (r is null) return Results.NotFound();

            // ZƏİF: sahib yoxlanılmır, müddət yoxlanılmır, status yoxlanılmır (ləğv edilmiş də təsdiqlənir).
            var seat = await db.Seats.FirstAsync(s => s.Id == r.SeatId);
            r.Status = ReservationStatus.Confirmed;
            r.ConfirmedAtUtc = time.GetUtcNow().UtcDateTime;
            seat.Status = SeatStatus.Booked;
            seat.HeldByUserId = r.UserId;
            seat.ReservationId = r.Id;
            seat.HoldExpiresAtUtc = null;
            await db.SaveChangesAsync();
            return Results.Ok(new { r.Id, Status = r.Status.ToString() });
        });

        // ------------------------------------------------------------------
        // 4) Başqasının rezervasiyasını ləğv etmək
        // ------------------------------------------------------------------
        lab.MapPost("/vulnerable/reservations/{id:guid}/cancel", async (Guid id, AppDbContext db, TimeProvider time) =>
        {
            var r = await db.Reservations.FirstOrDefaultAsync(x => x.Id == id);
            if (r is null) return Results.NotFound();

            // ZƏİF: sahib yoxlanılmır.
            var seat = await db.Seats.FirstAsync(s => s.Id == r.SeatId);
            r.Status = ReservationStatus.Cancelled;
            r.CancelledAtUtc = time.GetUtcNow().UtcDateTime;
            seat.Status = SeatStatus.Available;
            seat.HeldByUserId = null;
            seat.ReservationId = null;
            seat.HoldExpiresAtUtc = null;
            await db.SaveChangesAsync();
            return Results.Ok(new { r.Id, Status = r.Status.ToString() });
        });

        // ------------------------------------------------------------------
        // 5) SQL INJECTION: giriş SQL mətninə birbaşa birləşdirilir
        // ------------------------------------------------------------------
        lab.MapGet("/vulnerable/events/{eventId:guid}/seats/search", async (Guid eventId, string label, AppDbContext db) =>
        {
            // ZƏİF: "label" SQL mətninə birləşdirilir. Hücumçu mətnin strukturunu dəyişə bilər.
#pragma warning disable EF1002
            var sql = $"SELECT \"Label\" AS \"Value\" FROM \"Seats\" WHERE \"EventId\" = '{eventId}' AND \"Label\" = '{label}'";
            var rows = await db.Database.SqlQueryRaw<string>(sql).ToListAsync();
#pragma warning restore EF1002
            return Results.Ok(rows);
        });

        // ------------------------------------------------------------------
        // 6) MASS ASSIGNMENT: qeydiyyat zamanı istifadəçi öz rolunu seçir
        // ------------------------------------------------------------------
        lab.MapPost("/vulnerable/auth/register", [AllowAnonymous] async (
            VulnerableRegisterModel model, AppDbContext db, IPasswordHasher<User> hasher, TimeProvider time) =>
        {
            var user = new User
            {
                Email = model.Email.Trim().ToLowerInvariant(),
                Role = model.Role,                           // ZƏİF: gövdədən gələn rol olduğu kimi yazılır
                CreatedAtUtc = time.GetUtcNow().UtcDateTime
            };
            user.PasswordHash = hasher.HashPassword(user, model.Password);
            db.Users.Add(user);
            await db.SaveChangesAsync();
            return Results.Created($"/api/users/{user.Id}", new { user.Id, user.Email, Role = user.Role.ToString() });
        });

        // ------------------------------------------------------------------
        // 7) XƏTA EMALI: zəif versiya daxili detalları (stack trace, SQL) istifadəçiyə göstərir
        // ------------------------------------------------------------------
        lab.MapGet("/vulnerable/crash", async (AppDbContext db) =>
        {
            try
            {
                await db.Database.ExecuteSqlRawAsync("SELECT * FROM table_that_does_not_exist");
                return Results.Ok();
            }
            catch (Exception ex)
            {
                // ZƏİF: istisnanın bütün mətni (SQL, stack trace) istifadəçiyə qaytarılır.
                return Results.Text(ex.ToString(), "text/plain", statusCode: 500);
            }
        });

        // Eyni xəta, amma istisna tutulmur -> GlobalExceptionHandler təhlükəsiz cavab verir
        lab.MapGet("/secure/crash", async (AppDbContext db) =>
        {
            await db.Database.ExecuteSqlRawAsync("SELECT * FROM table_that_does_not_exist");
            return Results.Ok();
        });
    }
}
