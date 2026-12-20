using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using SecureTicketApi.Data;
using SecureTicketApi.Domain;
using SecureTicketApi.Dtos;
using SecureTicketApi.Infrastructure;

namespace SecureTicketApi.Services;

public enum ReservationError
{
    None,
    NotFound,            // yer/rezervasiya yoxdur VƏ YA başqasına məxsusdur (IDOR: fərqi bildirmirik)
    SeatUnavailable,     // yer artıq tutulub
    TooManyActiveHolds,  // istifadəçi limitini aşıb
    EventStarted,        // tədbir artıq başlayıb
    Expired,             // rezervasiyanın müddəti bitib
    InvalidState         // belə status keçidi icazəli deyil
}

public sealed record ReservationResult(ReservationError Error, ReservationDto? Reservation = null)
{
    public bool Ok => Error == ReservationError.None;
}

/// <summary>
/// Rezervasiya məntiqi. Bütün qərarlar SERVERDƏ və VERİLƏNLƏR BAZASINDA atomar şəkildə verilir.
///
/// Əsas ideya: "əvvəl yoxla, sonra yaz" (check-then-act) yanaşması paralel sorğularda səhvdir (TOCTOU / race condition).
/// Əvəzində yoxlama və yazma TEK BİR SQL UPDATE əmrində birləşdirilir:
///     UPDATE "Seats" SET ... WHERE "Id" = @id AND (yer boşdur VƏ YA tutma müddəti bitib)
/// PostgreSQL bu əmri sətir səviyyəsində kilidləyir; eyni anda gələn ikinci sorğu birincinin bitməsini gözləyir,
/// sonra şərti YENİDƏN yoxlayır və artıq uyğun gəlmədiyi üçün 0 sətir yeniləyir -> "yer tutulub" cavabı verilir.
/// </summary>
public sealed class ReservationService(
    AppDbContext db,
    TimeProvider time,
    IOptions<ReservationOptions> options,
    ILogger<ReservationService> logger)
{
    private readonly ReservationOptions _options = options.Value;

    // ------------------------------------------------------------------ REZERV ET
    public async Task<ReservationResult> ReserveAsync(Guid userId, Guid seatId, CancellationToken ct)
    {
        var now = time.GetUtcNow().UtcDateTime;   // SERVER vaxtı; istifadəçi cihazının saatı nəzərə alınmır

        var seatInfo = await db.Seats.AsNoTracking()
            .Where(s => s.Id == seatId)
            .Select(s => new { s.Id, s.Label, s.EventId, EventStartsAtUtc = s.Event.StartsAtUtc })
            .FirstOrDefaultAsync(ct);

        if (seatInfo is null) return Fail(ReservationError.NotFound);
        if (seatInfo.EventStartsAtUtc <= now) return Fail(ReservationError.EventStarted);

        var expires = now.AddMinutes(_options.HoldMinutes);
        var reservationId = Guid.NewGuid();

        await using var tx = await db.Database.BeginTransactionAsync(ct);

        // 1) Eyni istifadəçinin paralel sorğularını növbəyə qoyuruq (PostgreSQL "advisory lock").
        //    Bu olmasa, bir istifadəçi 10 paralel sorğu göndərib "maksimum 4 yer" limitini keçə bilərdi
        //    (çünki hamısı eyni anda "indi 0 yer tutub" görərdi).
        await db.Database.ExecuteSqlInterpolatedAsync(
            $"SELECT pg_advisory_xact_lock(hashtextextended({userId.ToString()}, 0))", ct);

        var activeHolds = await db.Reservations.CountAsync(
            r => r.UserId == userId && r.Status == ReservationStatus.Pending && r.ExpiresAtUtc > now, ct);

        if (activeHolds >= _options.MaxActiveHoldsPerUser)
        {
            await tx.RollbackAsync(ct);
            logger.LogWarning("Hold limit reached for user {UserId} (limit {Limit})", userId, _options.MaxActiveHoldsPerUser);
            return Fail(ReservationError.TooManyActiveHolds);
        }

        // 2) ATOMAR "tut": yer ya boşdur, ya da əvvəlki tutmanın müddəti bitib.
        var claimed = await db.Seats
            .Where(s => s.Id == seatId &&
                        (s.Status == SeatStatus.Available ||
                         (s.Status == SeatStatus.Held && s.HoldExpiresAtUtc <= now)))
            .ExecuteUpdateAsync(set => set
                .SetProperty(s => s.Status, SeatStatus.Held)
                .SetProperty(s => s.HeldByUserId, (Guid?)userId)
                .SetProperty(s => s.ReservationId, (Guid?)reservationId)
                .SetProperty(s => s.HoldExpiresAtUtc, (DateTime?)expires), ct);

        if (claimed == 0)
        {
            await tx.RollbackAsync(ct);
            logger.LogInformation("Seat {SeatId} is not available for user {UserId}", seatId, userId);
            return Fail(ReservationError.SeatUnavailable);
        }

        // 3) Əvvəlki (müddəti bitmiş) gözləyən rezervasiyaları "Expired" kimi işarələ
        await db.Reservations
            .Where(r => r.SeatId == seatId && r.Status == ReservationStatus.Pending)
            .ExecuteUpdateAsync(set => set.SetProperty(r => r.Status, ReservationStatus.Expired), ct);

        // 4) Yeni rezervasiyanı yaz. Sahib (UserId), status və bitmə vaxtı sorğudan yox, serverdən gəlir.
        var reservation = new Reservation
        {
            Id = reservationId,
            SeatId = seatId,
            UserId = userId,
            Status = ReservationStatus.Pending,
            CreatedAtUtc = now,
            ExpiresAtUtc = expires
        };
        db.Reservations.Add(reservation);
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);

        logger.LogInformation("Reservation {ReservationId} created: seat {SeatId}, user {UserId}, expires {ExpiresAtUtc:o}",
            reservationId, seatId, userId, expires);

        return new ReservationResult(ReservationError.None, ToDto(reservation, seatInfo.Label, seatInfo.EventId, now));
    }

    // ------------------------------------------------------------------ TƏSDİQLƏ
    public async Task<ReservationResult> ConfirmAsync(Guid userId, Guid reservationId, CancellationToken ct)
    {
        var now = time.GetUtcNow().UtcDateTime;

        // Sorğu "Id AND UserId" ilə süzülür: başqasının rezervasiyası tapılmır (IDOR-dan müdafiə).
        var reservation = await db.Reservations.AsNoTracking()
            .FirstOrDefaultAsync(r => r.Id == reservationId && r.UserId == userId, ct);
        if (reservation is null)
        {
            logger.LogWarning("Confirm denied: reservation {ReservationId} not found for user {UserId}", reservationId, userId);
            return Fail(ReservationError.NotFound);
        }

        await using var tx = await db.Database.BeginTransactionAsync(ct);

        // Yoxlamaların HAMISI (sahib, status, müddət) bir atomar UPDATE-in WHERE hissəsindədir.
        // Müddət bitibsə və ya başqa istifadəçi yeri artıq tutubsa, 0 sətir yenilənir.
        var seatRows = await db.Seats
            .Where(s => s.Id == reservation.SeatId &&
                        s.ReservationId == reservationId &&
                        s.HeldByUserId == userId &&
                        s.Status == SeatStatus.Held &&
                        s.HoldExpiresAtUtc > now)
            .ExecuteUpdateAsync(set => set
                .SetProperty(s => s.Status, SeatStatus.Booked)
                .SetProperty(s => s.HoldExpiresAtUtc, (DateTime?)null), ct);

        if (seatRows == 0)
        {
            await tx.RollbackAsync(ct);
            var error = await ClassifyFailureAsync(reservationId, now, ct);
            logger.LogWarning("Confirm rejected for reservation {ReservationId}, user {UserId}: {Reason}", reservationId, userId, error);
            return Fail(error);
        }

        var reservationRows = await db.Reservations
            .Where(r => r.Id == reservationId && r.UserId == userId && r.Status == ReservationStatus.Pending)
            .ExecuteUpdateAsync(set => set
                .SetProperty(r => r.Status, ReservationStatus.Confirmed)
                .SetProperty(r => r.ConfirmedAtUtc, (DateTime?)now), ct);

        if (reservationRows == 0)
        {
            await tx.RollbackAsync(ct);
            return Fail(ReservationError.InvalidState);
        }

        await tx.CommitAsync(ct);
        logger.LogInformation("Reservation {ReservationId} confirmed by user {UserId}", reservationId, userId);

        return new ReservationResult(ReservationError.None, await LoadDtoAsync(userId, reservationId, now, ct));
    }

    // ------------------------------------------------------------------ LƏĞV ET
    public async Task<ReservationResult> CancelAsync(Guid userId, Guid reservationId, CancellationToken ct)
    {
        var now = time.GetUtcNow().UtcDateTime;

        var reservation = await db.Reservations.AsNoTracking()
            .FirstOrDefaultAsync(r => r.Id == reservationId && r.UserId == userId, ct);
        if (reservation is null)
        {
            logger.LogWarning("Cancel denied: reservation {ReservationId} not found for user {UserId}", reservationId, userId);
            return Fail(ReservationError.NotFound);
        }

        await using var tx = await db.Database.BeginTransactionAsync(ct);

        // Ləğv etmək olar: (a) müddəti bitməmiş gözləyən rezervasiya, (b) təsdiqlənmiş rezervasiya.
        var seatRows = await db.Seats
            .Where(s => s.Id == reservation.SeatId &&
                        s.ReservationId == reservationId &&
                        s.HeldByUserId == userId &&
                        ((s.Status == SeatStatus.Held && s.HoldExpiresAtUtc > now) || s.Status == SeatStatus.Booked))
            .ExecuteUpdateAsync(set => set
                .SetProperty(s => s.Status, SeatStatus.Available)
                .SetProperty(s => s.HeldByUserId, (Guid?)null)
                .SetProperty(s => s.ReservationId, (Guid?)null)
                .SetProperty(s => s.HoldExpiresAtUtc, (DateTime?)null), ct);

        if (seatRows == 0)
        {
            await tx.RollbackAsync(ct);
            var error = await ClassifyFailureAsync(reservationId, now, ct);
            logger.LogWarning("Cancel rejected for reservation {ReservationId}, user {UserId}: {Reason}", reservationId, userId, error);
            return Fail(error);
        }

        var reservationRows = await db.Reservations
            .Where(r => r.Id == reservationId && r.UserId == userId &&
                        (r.Status == ReservationStatus.Pending || r.Status == ReservationStatus.Confirmed))
            .ExecuteUpdateAsync(set => set
                .SetProperty(r => r.Status, ReservationStatus.Cancelled)
                .SetProperty(r => r.CancelledAtUtc, (DateTime?)now), ct);

        if (reservationRows == 0)
        {
            await tx.RollbackAsync(ct);
            return Fail(ReservationError.InvalidState);
        }

        await tx.CommitAsync(ct);
        logger.LogInformation("Reservation {ReservationId} cancelled by user {UserId}", reservationId, userId);

        return new ReservationResult(ReservationError.None, await LoadDtoAsync(userId, reservationId, now, ct));
    }

    // ------------------------------------------------------------------ OXU
    public async Task<ReservationDto?> GetAsync(Guid userId, Guid reservationId, CancellationToken ct)
    {
        var now = time.GetUtcNow().UtcDateTime;
        return await LoadDtoAsync(userId, reservationId, now, ct);
    }

    public async Task<PagedResult<ReservationDto>> ListAsync(Guid userId, int page, int pageSize, CancellationToken ct)
    {
        var now = time.GetUtcNow().UtcDateTime;

        var query = db.Reservations.AsNoTracking().Where(r => r.UserId == userId);   // yalnız öz rezervasiyaları
        var total = await query.CountAsync(ct);

        var rows = await query
            .OrderByDescending(r => r.CreatedAtUtc)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .Select(r => new { Reservation = r, r.Seat.Label, r.Seat.EventId })
            .ToListAsync(ct);

        var items = rows.Select(x => ToDto(x.Reservation, x.Label, x.EventId, now)).ToList();
        return new PagedResult<ReservationDto>(items, page, pageSize, total);
    }

    // ------------------------------------------------------------------ KÖMƏKÇİLƏR
    private async Task<ReservationDto?> LoadDtoAsync(Guid userId, Guid reservationId, DateTime now, CancellationToken ct)
    {
        var row = await db.Reservations.AsNoTracking()
            .Where(r => r.Id == reservationId && r.UserId == userId)
            .Select(r => new { Reservation = r, r.Seat.Label, r.Seat.EventId })
            .FirstOrDefaultAsync(ct);

        return row is null ? null : ToDto(row.Reservation, row.Label, row.EventId, now);
    }

    /// <summary>Atomar UPDATE 0 sətir yenilədikdə, istifadəçiyə düzgün səbəbi bildirmək üçün vəziyyəti oxuyuruq.</summary>
    private async Task<ReservationError> ClassifyFailureAsync(Guid reservationId, DateTime now, CancellationToken ct)
    {
        var fresh = await db.Reservations.AsNoTracking()
            .Where(r => r.Id == reservationId)
            .Select(r => new { r.Status, r.ExpiresAtUtc })
            .FirstOrDefaultAsync(ct);

        if (fresh is null) return ReservationError.NotFound;

        var expired = fresh.Status == ReservationStatus.Expired ||
                      (fresh.Status == ReservationStatus.Pending && fresh.ExpiresAtUtc <= now);

        return expired ? ReservationError.Expired : ReservationError.InvalidState;
    }

    /// <summary>Cavabda "Pending" amma vaxtı keçmiş rezervasiya serverin hesabı ilə "Expired" göstərilir.</summary>
    private static ReservationDto ToDto(Reservation r, string seatLabel, Guid eventId, DateTime now)
    {
        var status = r.Status == ReservationStatus.Pending && r.ExpiresAtUtc <= now ? ReservationStatus.Expired : r.Status;
        return new ReservationDto(r.Id, r.SeatId, seatLabel, eventId, status.ToString(),
            r.CreatedAtUtc, r.ExpiresAtUtc, r.ConfirmedAtUtc, r.CancelledAtUtc);
    }

    private static ReservationResult Fail(ReservationError error) => new(error);
}
