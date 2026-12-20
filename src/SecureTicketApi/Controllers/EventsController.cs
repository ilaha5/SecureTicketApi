using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecureTicketApi.Data;
using SecureTicketApi.Domain;
using SecureTicketApi.Dtos;
using SecureTicketApi.Infrastructure;

namespace SecureTicketApi.Controllers;

[ApiController]
[Route("api/events")]
public sealed class EventsController(AppDbContext db, TimeProvider time, ILogger<EventsController> logger) : ApiControllerBase
{
    /// <summary>List events (paged).</summary>
    [HttpGet]
    [ProducesResponseType<PagedResult<EventDto>>(StatusCodes.Status200OK)]
    public async Task<IActionResult> List([FromQuery] PageQuery paging, CancellationToken ct)
    {
        var total = await db.Events.CountAsync(ct);
        var items = await db.Events.AsNoTracking()
            .OrderBy(e => e.StartsAtUtc)
            .Skip((paging.Page - 1) * paging.PageSize)
            .Take(paging.PageSize)
            .Select(e => new EventDto(e.Id, e.Name, e.Venue, e.StartsAtUtc, e.Seats.Count))
            .ToListAsync(ct);

        return Ok(new PagedResult<EventDto>(items, paging.Page, paging.PageSize, total));
    }

    /// <summary>Create an event with a generated seat grid (Admin only).</summary>
    [HttpPost]
    [Authorize(Roles = "Admin")]   // yalnız administrator; adi istifadəçi 403 alır
    [ProducesResponseType<EventDto>(StatusCodes.Status201Created)]
    public async Task<IActionResult> Create(CreateEventRequest request, CancellationToken ct)
    {
        var now = time.GetUtcNow().UtcDateTime;
        var ev = new TicketEvent
        {
            Name = request.Name.Trim(),
            Venue = request.Venue.Trim(),
            StartsAtUtc = DateTime.SpecifyKind(request.StartsAtUtc, DateTimeKind.Utc),
            CreatedByUserId = User.GetUserId(),
            CreatedAtUtc = now
        };

        for (var row = 0; row < request.RowCount; row++)
            for (var number = 1; number <= request.SeatsPerRow; number++)
                ev.Seats.Add(new Seat { EventId = ev.Id, Label = $"{(char)('A' + row)}{number}", Status = SeatStatus.Available });

        db.Events.Add(ev);
        await db.SaveChangesAsync(ct);

        logger.LogInformation("Event {EventId} created by admin {UserId} with {SeatCount} seats", ev.Id, ev.CreatedByUserId, ev.Seats.Count);

        var dto = new EventDto(ev.Id, ev.Name, ev.Venue, ev.StartsAtUtc, ev.Seats.Count);
        return CreatedAtAction(nameof(GetSeats), new { eventId = ev.Id }, dto);
    }

    /// <summary>List the seats of an event. Optionally only free seats, or a single seat label.</summary>
    [HttpGet("{eventId:guid}/seats")]
    [ProducesResponseType<IReadOnlyList<SeatDto>>(StatusCodes.Status200OK)]
    public async Task<IActionResult> GetSeats(Guid eventId, [FromQuery] SeatQuery query, CancellationToken ct)
    {
        var now = time.GetUtcNow().UtcDateTime;

        // LINQ -> EF Core bütün dəyərləri SQL parametri kimi göndərir (string birləşdirmə YOXDUR) = SQL Injection mümkün deyil.
        var seats = db.Seats.AsNoTracking().Where(s => s.EventId == eventId);

        if (query.Label is not null)
            seats = seats.Where(s => s.Label == query.Label);

        // "Boşdur" server vaxtına görə hesablanır: müddəti bitmiş tutma da boş sayılır
        if (query.OnlyAvailable)
            seats = seats.Where(s => s.Status == SeatStatus.Available || (s.Status == SeatStatus.Held && s.HoldExpiresAtUtc <= now));

        var rows = await seats.OrderBy(s => s.Label.Length).ThenBy(s => s.Label)
            .Select(s => new { s.Id, s.Label, s.Status, s.HoldExpiresAtUtc })
            .ToListAsync(ct);

        IReadOnlyList<SeatDto> result = rows
            .Select(s => new SeatDto(s.Id, s.Label,
                s.Status == SeatStatus.Available || (s.Status == SeatStatus.Held && s.HoldExpiresAtUtc <= now)))
            .ToList();

        return Ok(result);
    }
}
