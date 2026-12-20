using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using SecureTicketApi.Data;
using SecureTicketApi.Domain;

namespace SecureTicketApi.Services;

/// <summary>
/// İlk administratoru yaradır. E-poçt və parol kodda YAZILMIR: user-secrets və ya mühit dəyişənlərindən
/// (Seed:AdminEmail, Seed:AdminPassword) oxunur. Dəyərlər verilməyibsə heç nə edilmir.
/// </summary>
public static class AdminSeeder
{
    public static async Task SeedAsync(IServiceProvider services, IConfiguration configuration)
    {
        var email = configuration["Seed:AdminEmail"]?.Trim().ToLowerInvariant();
        var password = configuration["Seed:AdminPassword"];

        if (string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(password)) return;
        if (password.Length < 12) throw new InvalidOperationException("Seed:AdminPassword must be at least 12 characters long.");

        var db = services.GetRequiredService<AppDbContext>();
        if (await db.Users.AnyAsync(u => u.Email == email)) return;

        var hasher = services.GetRequiredService<IPasswordHasher<User>>();
        var admin = new User { Email = email, Role = UserRole.Admin, CreatedAtUtc = DateTime.UtcNow };
        admin.PasswordHash = hasher.HashPassword(admin, password);

        db.Users.Add(admin);
        await db.SaveChangesAsync();

        services.GetRequiredService<ILoggerFactory>().CreateLogger("AdminSeeder")
            .LogInformation("Initial administrator account created (id {UserId})", admin.Id);
    }
}
