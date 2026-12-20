using System.ComponentModel.DataAnnotations;

namespace SecureTicketApi.Dtos;

// ---------------------------------------------------------------------------
// DTO = "Data Transfer Object". Sorğu və cavab modelləri entity-lərdən AYRIDIR.
//  * Sorğu DTO-sunda yalnız istifadəçinin göndərməyə ixtiyarı olan sahələr var
//    (məsələn Role, UserId, Status, ExpiresAtUtc yoxdur) -> Mass Assignment mümkün deyil.
//  * Cavab DTO-sunda yalnız lazım olan sahələr var (məsələn başqasının UserId-si yoxdur).
// Sadə yoxlamalar Data Annotations ilə, mürəkkəb qaydalar FluentValidation ilə (Validators qovluğu).
// ---------------------------------------------------------------------------

public sealed class RegisterRequest
{
    [Required, StringLength(254)] public string Email { get; init; } = "";
    [Required, StringLength(128)] public string Password { get; init; } = "";
}

public sealed class LoginRequest
{
    [Required, StringLength(254)] public string Email { get; init; } = "";
    [Required, StringLength(128)] public string Password { get; init; } = "";
}

public sealed record UserDto(Guid Id, string Email, string Role);
public sealed record AuthResponse(string AccessToken, DateTime ExpiresAtUtc);

public sealed class CreateEventRequest
{
    [Required, StringLength(200)] public string Name { get; init; } = "";
    [Required, StringLength(200)] public string Venue { get; init; } = "";
    public DateTime StartsAtUtc { get; init; }
    public int RowCount { get; init; }
    public int SeatsPerRow { get; init; }
}

public sealed record EventDto(Guid Id, string Name, string Venue, DateTime StartsAtUtc, int SeatCount);

/// <summary>Cavabda yerin yalnız nömrəsi və boş olub-olmadığı görünür; kimin tutduğu GÖRÜNMÜR.</summary>
public sealed record SeatDto(Guid Id, string Label, bool IsAvailable);

public sealed class SeatQuery
{
    /// <summary>İstəyə bağlı: yer nömrəsinə görə axtarış (məs. A12).</summary>
    public string? Label { get; init; }
    public bool OnlyAvailable { get; init; }
}

public sealed class PageQuery
{
    public int Page { get; init; } = 1;
    public int PageSize { get; init; } = 20;
}

public sealed record PagedResult<T>(IReadOnlyList<T> Items, int Page, int PageSize, int TotalCount);

public sealed class ReserveRequest
{
    public Guid SeatId { get; init; }
}

public sealed record ReservationDto(
    Guid Id,
    Guid SeatId,
    string SeatLabel,
    Guid EventId,
    string Status,
    DateTime CreatedAtUtc,
    DateTime ExpiresAtUtc,
    DateTime? ConfirmedAtUtc,
    DateTime? CancelledAtUtc);
