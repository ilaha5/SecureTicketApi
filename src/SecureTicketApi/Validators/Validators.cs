using FluentValidation;
using SecureTicketApi.Dtos;

namespace SecureTicketApi.Validators;

// ---------------------------------------------------------------------------
// Giriş verilənlərinin yoxlanılması (FluentValidation).
// Prinsip: "heç bir giriş verilənliyinə etibar etmə". Yoxlama serverdə aparılır,
// çünki istemci tərəfindəki yoxlamanı hücumçu asanlıqla keçə bilər.
// ---------------------------------------------------------------------------

public sealed class RegisterRequestValidator : AbstractValidator<RegisterRequest>
{
    public RegisterRequestValidator()
    {
        RuleFor(x => x.Email).NotEmpty().MaximumLength(254).EmailAddress();
        RuleFor(x => x.Password)
            .NotEmpty()
            .MinimumLength(12).WithMessage("Password must be at least 12 characters long.")
            .MaximumLength(128)
            .Matches("[a-z]").WithMessage("Password must contain a lowercase letter.")
            .Matches("[A-Z]").WithMessage("Password must contain an uppercase letter.")
            .Matches("[0-9]").WithMessage("Password must contain a digit.");
    }
}

public sealed class LoginRequestValidator : AbstractValidator<LoginRequest>
{
    public LoginRequestValidator()
    {
        RuleFor(x => x.Email).NotEmpty().MaximumLength(254);
        RuleFor(x => x.Password).NotEmpty().MaximumLength(128);
    }
}

public sealed class CreateEventRequestValidator : AbstractValidator<CreateEventRequest>
{
    public const int MaxSeatsPerEvent = 500;

    public CreateEventRequestValidator()
    {
        RuleFor(x => x.Name).NotEmpty().MaximumLength(200);
        RuleFor(x => x.Venue).NotEmpty().MaximumLength(200);
        RuleFor(x => x.StartsAtUtc).Must(d => d > DateTime.UtcNow).WithMessage("Event must start in the future.");
        RuleFor(x => x.RowCount).InclusiveBetween(1, 26);
        RuleFor(x => x.SeatsPerRow).InclusiveBetween(1, 50);
        // Resurs tükənməsinin qarşısını almaq üçün bir tədbirdə maksimum yer sayı məhdudlaşdırılıb
        RuleFor(x => x).Must(x => (long)x.RowCount * x.SeatsPerRow <= MaxSeatsPerEvent)
            .WithName("SeatCount").WithMessage($"An event can have at most {MaxSeatsPerEvent} seats.");
    }
}

public sealed class ReserveRequestValidator : AbstractValidator<ReserveRequest>
{
    public ReserveRequestValidator()
    {
        RuleFor(x => x.SeatId).NotEqual(Guid.Empty);
    }
}

public sealed class SeatQueryValidator : AbstractValidator<SeatQuery>
{
    public SeatQueryValidator()
    {
        // "Allowlist" yanaşması: yalnız bir böyük hərf + 1-3 rəqəm (A12 kimi) qəbul edilir.
        // Bu, SQL Injection və digər xüsusi simvolların daha giriş mərhələsində rədd edilməsini təmin edir.
        RuleFor(x => x.Label!).Matches("^[A-Z][0-9]{1,3}$")
            .When(x => x.Label is not null)
            .WithMessage("Label must look like A12.");
    }
}

public sealed class PageQueryValidator : AbstractValidator<PageQuery>
{
    public PageQueryValidator()
    {
        RuleFor(x => x.Page).GreaterThanOrEqualTo(1);
        RuleFor(x => x.PageSize).InclusiveBetween(1, 100);   // həddindən artıq böyük cavabların qarşısı
    }
}
