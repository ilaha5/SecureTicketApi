using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using SecureTicketApi.Data;
using SecureTicketApi.Domain;
using SecureTicketApi.Infrastructure;

namespace SecureTicketApi.Services;

/// <summary>
/// Arxa planda işləyən təmizləyici: müddəti bitmiş müvəqqəti tutmaları azad edir.
/// Müddətin idarə olunması tamamilə SERVER tərəfindədir; istifadəçi heç nə göndərmir.
/// (Təmizləyici işləməsə belə sistem düzgün qalır, çünki rezervasiya və siyahı sorğuları da müddəti özləri yoxlayır.)
/// </summary>
public sealed class ExpiredReservationCleaner(
    IServiceScopeFactory scopeFactory,
    TimeProvider time,
    IOptions<CleanupOptions> options,
    ILogger<ExpiredReservationCleaner> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!options.Value.Enabled) return;

        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(Math.Max(1, options.Value.IntervalSeconds)));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                await RunOnceAsync(stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogError(ex, "Expired reservation cleanup failed");
            }
        }
    }

    /// <summary>Bir təmizləmə dövrü. Testlərdə birbaşa çağırılır.</summary>
    public async Task<(int SeatsReleased, int ReservationsExpired)> RunOnceAsync(CancellationToken ct)
    {
        await using var scope = scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var now = time.GetUtcNow().UtcDateTime;

        await using var tx = await db.Database.BeginTransactionAsync(ct);

        // Kilid ardıcıllığı həmişə eynidir: əvvəl yer (Seats), sonra rezervasiya (Reservations) -> deadlock olmur.
        var seats = await db.Seats
            .Where(s => s.Status == SeatStatus.Held && s.HoldExpiresAtUtc <= now)
            .ExecuteUpdateAsync(set => set
                .SetProperty(s => s.Status, SeatStatus.Available)
                .SetProperty(s => s.HeldByUserId, (Guid?)null)
                .SetProperty(s => s.ReservationId, (Guid?)null)
                .SetProperty(s => s.HoldExpiresAtUtc, (DateTime?)null), ct);

        var reservations = await db.Reservations
            .Where(r => r.Status == ReservationStatus.Pending && r.ExpiresAtUtc <= now)
            .ExecuteUpdateAsync(set => set.SetProperty(r => r.Status, ReservationStatus.Expired), ct);

        await tx.CommitAsync(ct);

        if (seats > 0 || reservations > 0)
            logger.LogInformation("Cleanup: {Seats} seats released, {Reservations} reservations expired", seats, reservations);

        return (seats, reservations);
    }
}
