using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using SecureTicketApi.Dtos;
using SecureTicketApi.Infrastructure;
using SecureTicketApi.Services;

namespace SecureTicketApi.Controllers;

[ApiController]
[Route("api/reservations")]
public sealed class ReservationsController(ReservationService service) : ApiControllerBase
{
    /// <summary>Reserve (temporarily hold) a seat. Only one of several concurrent requests can succeed.</summary>
    [HttpPost]
    [EnableRateLimiting(RateLimitPolicies.Booking)]
    [ProducesResponseType<ReservationDto>(StatusCodes.Status201Created)]
    public async Task<IActionResult> Reserve(ReserveRequest request, CancellationToken ct)
    {
        var result = await service.ReserveAsync(User.GetUserId(), request.SeatId, ct);
        return result.Ok
            ? CreatedAtAction(nameof(GetById), new { id = result.Reservation!.Id }, result.Reservation)
            : MapError(result.Error);
    }

    /// <summary>List my reservations (paged).</summary>
    [HttpGet]
    [ProducesResponseType<PagedResult<ReservationDto>>(StatusCodes.Status200OK)]
    public async Task<IActionResult> ListMine([FromQuery] PageQuery paging, CancellationToken ct)
        => Ok(await service.ListAsync(User.GetUserId(), paging.Page, paging.PageSize, ct));

    /// <summary>Get one of my reservations. Someone else's reservation is reported as 404.</summary>
    [HttpGet("{id:guid}")]
    [ProducesResponseType<ReservationDto>(StatusCodes.Status200OK)]
    public async Task<IActionResult> GetById(Guid id, CancellationToken ct)
    {
        var dto = await service.GetAsync(User.GetUserId(), id, ct);
        return dto is null ? MapError(ReservationError.NotFound) : Ok(dto);
    }

    /// <summary>Confirm my reservation before it expires.</summary>
    [HttpPost("{id:guid}/confirm")]
    [EnableRateLimiting(RateLimitPolicies.Booking)]
    [ProducesResponseType<ReservationDto>(StatusCodes.Status200OK)]
    public async Task<IActionResult> Confirm(Guid id, CancellationToken ct)
    {
        var result = await service.ConfirmAsync(User.GetUserId(), id, ct);
        return result.Ok ? Ok(result.Reservation) : MapError(result.Error);
    }

    /// <summary>Cancel my reservation.</summary>
    [HttpPost("{id:guid}/cancel")]
    [EnableRateLimiting(RateLimitPolicies.Booking)]
    [ProducesResponseType<ReservationDto>(StatusCodes.Status200OK)]
    public async Task<IActionResult> Cancel(Guid id, CancellationToken ct)
    {
        var result = await service.CancelAsync(User.GetUserId(), id, ct);
        return result.Ok ? Ok(result.Reservation) : MapError(result.Error);
    }

    private IActionResult MapError(ReservationError error) => error switch
    {
        ReservationError.NotFound => ApiProblem(StatusCodes.Status404NotFound, "not_found", "Resource not found."),
        ReservationError.SeatUnavailable => ApiProblem(StatusCodes.Status409Conflict, "seat_unavailable", "The seat is not available."),
        ReservationError.TooManyActiveHolds => ApiProblem(StatusCodes.Status409Conflict, "too_many_active_holds", "You have too many unconfirmed reservations."),
        ReservationError.EventStarted => ApiProblem(StatusCodes.Status409Conflict, "event_started", "The event has already started."),
        ReservationError.Expired => ApiProblem(StatusCodes.Status409Conflict, "reservation_expired", "The reservation has expired."),
        ReservationError.InvalidState => ApiProblem(StatusCodes.Status409Conflict, "invalid_state_transition", "This action is not allowed in the current reservation state."),
        _ => ApiProblem(StatusCodes.Status500InternalServerError, "internal_error", "An unexpected error occurred.")
    };
}
