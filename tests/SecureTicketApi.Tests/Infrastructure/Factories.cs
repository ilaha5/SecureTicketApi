namespace SecureTicketApi.Tests.Infrastructure;

// Xüsusi konfiqurasiyalı fabriklər. Hər biri öz verilənlər bazası və öz rate-limit sayğacı ilə işləyir.

/// <summary>Kiçik limitlər: rate limiting testləri üçün (rezervasiya: 5/dəq, giriş: 3/dəq).</summary>
public sealed class StrictRateLimitFactory : ApiFactory
{
    protected override Dictionary<string, string?> Overrides => new()
    {
        ["RateLimiting:Booking:PermitLimit"] = "5",
        ["RateLimiting:Booking:WindowSeconds"] = "60",
        ["RateLimiting:Auth:PermitLimit"] = "3",
        ["RateLimiting:Auth:WindowSeconds"] = "60"
    };
}

/// <summary>JWT açarı verilməyib: tətbiq işə düşməməlidir.</summary>
public sealed class MissingKeyFactory : ApiFactory
{
    protected override Dictionary<string, string?> Overrides => new() { ["Jwt:Key"] = "" };
}

/// <summary>JWT açarı çox qısadır (32 baytdan az): tətbiq işə düşməməlidir.</summary>
public sealed class WeakKeyFactory : ApiFactory
{
    protected override Dictionary<string, string?> Overrides => new() { ["Jwt:Key"] = "short-key" };
}

/// <summary>Lab endpointləri söndürülüb (standart vəziyyət).</summary>
public sealed class LabDisabledFactory : ApiFactory
{
    protected override Dictionary<string, string?> Overrides => new() { ["Lab:Enabled"] = "false" };
}

/// <summary>Production mühitində lab açılmağa çalışılır: tətbiq işə düşməməlidir.</summary>
public sealed class ProductionLabFactory : ApiFactory
{
    protected override string EnvironmentName => "Production";
    protected override Dictionary<string, string?> Overrides => new() { ["Lab:Enabled"] = "true" };
}

/// <summary>Swagger açıqdır.</summary>
public sealed class SwaggerFactory : ApiFactory
{
    protected override Dictionary<string, string?> Overrides => new() { ["Swagger:Enabled"] = "true" };
}
