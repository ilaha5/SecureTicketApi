using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using SecureTicketApi.Data;
using SecureTicketApi.Domain;
using SecureTicketApi.Dtos;
using SecureTicketApi.Infrastructure;
using SecureTicketApi.Services;

namespace SecureTicketApi.Controllers;

[ApiController]
[Route("api/auth")]
[AllowAnonymous]
[EnableRateLimiting(RateLimitPolicies.Auth)]   // brute force-a qarşı: IP başına dəqiqədə məhdud sayda cəhd
public sealed class AuthController(
    AppDbContext db,
    IPasswordHasher<User> hasher,
    TokenService tokens,
    TimeProvider time,
    ILogger<AuthController> logger) : ApiControllerBase
{
    // Mövcud olmayan istifadəçi üçün də parol yoxlaması aparılır ki, cavab vaxtına görə
    // "belə e-poçt var/yoxdur" bilinməsin (user enumeration-a qarşı).
    private static readonly User DummyUser = new() { Email = "dummy@invalid" };
    private static readonly Lazy<string> DummyHash = new(() => new PasswordHasher<User>().HashPassword(DummyUser, "dummy-password-not-used"));

    /// <summary>Register a new user. Role is always "User"; it cannot be chosen by the caller.</summary>
    [HttpPost("register")]
    [ProducesResponseType<UserDto>(StatusCodes.Status201Created)]
    public async Task<IActionResult> Register(RegisterRequest request, CancellationToken ct)
    {
        var email = request.Email.Trim().ToLowerInvariant();

        if (await db.Users.AnyAsync(u => u.Email == email, ct))
            return ApiProblem(StatusCodes.Status409Conflict, "email_taken", "This e-mail is already registered.");

        var user = new User
        {
            Email = email,
            Role = UserRole.User,                         // rolu istifadəçi seçə bilməz
            CreatedAtUtc = time.GetUtcNow().UtcDateTime
        };
        user.PasswordHash = hasher.HashPassword(user, request.Password);   // PBKDF2 + təsadüfi duz

        db.Users.Add(user);
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            // Paralel qeydiyyat halında unikal indeks ikinci cəhdi rədd edir
            return ApiProblem(StatusCodes.Status409Conflict, "email_taken", "This e-mail is already registered.");
        }

        logger.LogInformation("User registered: {UserId}", user.Id);   // e-poçt və parol jurnala YAZILMIR
        return Created($"/api/users/{user.Id}", new UserDto(user.Id, user.Email, user.Role.ToString()));
    }

    /// <summary>Log in and receive a short-lived JWT access token.</summary>
    [HttpPost("login")]
    [ProducesResponseType<AuthResponse>(StatusCodes.Status200OK)]
    public async Task<IActionResult> Login(LoginRequest request, CancellationToken ct)
    {
        var email = request.Email.Trim().ToLowerInvariant();
        var user = await db.Users.FirstOrDefaultAsync(u => u.Email == email, ct);

        var verified = false;
        if (user is null)
        {
            hasher.VerifyHashedPassword(DummyUser, DummyHash.Value, request.Password);   // vaxtı bərabərləşdirmək üçün
        }
        else
        {
            var result = hasher.VerifyHashedPassword(user, user.PasswordHash, request.Password);
            verified = result is PasswordVerificationResult.Success or PasswordVerificationResult.SuccessRehashNeeded;
        }

        if (!verified)
        {
            // Hər iki halda (e-poçt yoxdur / parol səhvdir) EYNİ cavab verilir
            logger.LogWarning("Failed login attempt for {MaskedEmail}", LogMasking.MaskEmail(email));
            return ApiProblem(StatusCodes.Status401Unauthorized, "invalid_credentials", "Invalid e-mail or password.");
        }

        var (token, expires) = tokens.Create(user!);
        logger.LogInformation("User logged in: {UserId}", user!.Id);
        return Ok(new AuthResponse(token, expires));
    }
}
