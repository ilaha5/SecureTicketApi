namespace SecureTicketApi.Infrastructure;

// ---------------------------------------------------------------------------
// Konfiqurasiya sinifləri. Dəyərlər appsettings.json-dan (məxfi olmayanlar) və
// user-secrets / mühit dəyişənlərindən (məxfi olanlar) oxunur.
// ---------------------------------------------------------------------------

public sealed class JwtOptions
{
    public const string Section = "Jwt";

    public string Issuer { get; set; } = "";
    public string Audience { get; set; } = "";

    /// <summary>İmza açarı. MƏXFİDİR: appsettings.json-da OLMAMALIDIR (user-secrets və ya mühit dəyişəni).</summary>
    public string Key { get; set; } = "";

    public int AccessTokenMinutes { get; set; } = 15;
}

public sealed class ReservationOptions
{
    public const string Section = "Reservation";

    /// <summary>Yer rezervasiyadan sonra neçə dəqiqə müvəqqəti tutulur.</summary>
    public int HoldMinutes { get; set; } = 10;

    /// <summary>Bir istifadəçinin eyni anda ödənilməmiş neçə yeri tuta biləcəyi (yerlərin süni tutulmasına qarşı).</summary>
    public int MaxActiveHoldsPerUser { get; set; } = 4;
}

public sealed class LimitRule
{
    public int PermitLimit { get; set; }
    public int WindowSeconds { get; set; }
}

public sealed class RateLimitSettings
{
    public const string Section = "RateLimiting";

    /// <summary>Qeydiyyat və giriş: IP ünvanı başına.</summary>
    public LimitRule Auth { get; set; } = new() { PermitLimit = 5, WindowSeconds = 60 };

    /// <summary>Rezervasiya əməliyyatları: istifadəçi başına.</summary>
    public LimitRule Booking { get; set; } = new() { PermitLimit = 20, WindowSeconds = 60 };
}

public sealed class CleanupOptions
{
    public const string Section = "Cleanup";

    public bool Enabled { get; set; } = true;
    public int IntervalSeconds { get; set; } = 30;
}

public sealed class LabOptions
{
    public const string Section = "Lab";

    /// <summary>true olarsa qəsdən zəif "lab" endpointləri açılır. Yalnız təhsil/test üçün.</summary>
    public bool Enabled { get; set; }

    /// <summary>Zəif rezervasiyada "yoxla" ilə "yaz" arasındakı süni gecikmə (race condition pəncərəsini göstərmək üçün).</summary>
    public int DelayMs { get; set; } = 200;
}

public static class RateLimitPolicies
{
    public const string Auth = "auth";
    public const string Booking = "booking";
}
