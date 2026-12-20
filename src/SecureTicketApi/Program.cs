using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.RateLimiting;
using FluentValidation;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi.Models;
using SecureTicketApi.Data;
using SecureTicketApi.Domain;
using SecureTicketApi.Infrastructure;
using SecureTicketApi.Lab;
using SecureTicketApi.Services;
using Serilog;

var builder = WebApplication.CreateBuilder(args);

// ---------------------------------------------------------------------------
// 1) JURNALLAŞDIRMA (Serilog). Sorğunun gövdəsi, parol və token jurnala YAZILMIR.
// ---------------------------------------------------------------------------
builder.Host.UseSerilog((context, services, configuration) => configuration
    .ReadFrom.Configuration(context.Configuration)
    .ReadFrom.Services(services)
    .Enrich.FromLogContext()
    .WriteTo.Console());

// ---------------------------------------------------------------------------
// 2) KONFİQURASİYA VƏ MƏXFİ MƏLUMATLAR
//    Məxfi dəyərlər (JWT açarı, DB parolu) kodda və appsettings.json-da YOXDUR.
//    Onlar user-secrets (inkişaf) və ya mühit dəyişənləri (server) vasitəsilə verilir.
//    Dəyər yoxdursa və ya zəifdirsə tətbiq işə düşmür (fail fast).
// ---------------------------------------------------------------------------
builder.Services.AddOptions<JwtOptions>()
    .Bind(builder.Configuration.GetSection(JwtOptions.Section))
    .Validate(o => !string.IsNullOrWhiteSpace(o.Key) && Encoding.UTF8.GetByteCount(o.Key) >= 32,
        "Jwt:Key is missing or shorter than 32 bytes. Set it with user-secrets or an environment variable.")
    .Validate(o => !string.IsNullOrWhiteSpace(o.Issuer) && !string.IsNullOrWhiteSpace(o.Audience),
        "Jwt:Issuer and Jwt:Audience must be configured.")
    .Validate(o => o.AccessTokenMinutes is >= 1 and <= 60, "Jwt:AccessTokenMinutes must be between 1 and 60.")
    .ValidateOnStart();

builder.Services.AddOptions<ReservationOptions>().Bind(builder.Configuration.GetSection(ReservationOptions.Section));
builder.Services.AddOptions<RateLimitSettings>().Bind(builder.Configuration.GetSection(RateLimitSettings.Section));
builder.Services.AddOptions<CleanupOptions>().Bind(builder.Configuration.GetSection(CleanupOptions.Section));
builder.Services.AddOptions<LabOptions>().Bind(builder.Configuration.GetSection(LabOptions.Section));

// ---------------------------------------------------------------------------
// 3) VERİLƏNLƏR BAZASI (PostgreSQL + Entity Framework Core)
// ---------------------------------------------------------------------------
builder.Services.AddDbContext<AppDbContext>((sp, options) =>
{
    var connectionString = sp.GetRequiredService<IConfiguration>().GetConnectionString("Default")
        ?? throw new InvalidOperationException("ConnectionStrings:Default is not configured. Set it with user-secrets or an environment variable.");
    options.UseNpgsql(connectionString);
    // Həssas məlumatların (SQL parametr dəyərləri) jurnala düşməməsi üçün EnableSensitiveDataLogging() ƏLAVƏ EDİLMİR.
});

builder.Services.AddSingleton(TimeProvider.System);   // vaxt mənbəyi: testlərdə saxta saatla əvəz edilir
builder.Services.AddSingleton<IPasswordHasher<User>, PasswordHasher<User>>();   // PBKDF2 ilə parol heşləmə
builder.Services.AddSingleton<TokenService>();
builder.Services.AddScoped<ReservationService>();
builder.Services.AddSingleton<ExpiredReservationCleaner>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<ExpiredReservationCleaner>());

// ---------------------------------------------------------------------------
// 4) AUTENTİFİKASİYA (JWT) VƏ AVTORİZASİYA
// ---------------------------------------------------------------------------
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer();
builder.Services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
    .Configure<IOptions<JwtOptions>>((bearer, jwtOptions) =>
    {
        var jwt = jwtOptions.Value;
        bearer.MapInboundClaims = false;   // "sub" və "role" adları dəyişdirilmədən qalsın
        bearer.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true, ValidIssuer = jwt.Issuer,
            ValidateAudience = true, ValidAudience = jwt.Audience,
            ValidateLifetime = true, RequireExpirationTime = true,
            RequireSignedTokens = true, ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwt.Key)),
            ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256 },   // "alg: none" və başqa alqoritmlər rədd edilir
            ClockSkew = TimeSpan.FromSeconds(30),
            NameClaimType = "sub",
            RoleClaimType = "role"
        };
    });

builder.Services.AddAuthorization(options =>
{
    // Standart qayda: [AllowAnonymous] olmayan HƏR endpoint üçün giriş tələb olunur ("default deny").
    options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
});

// ---------------------------------------------------------------------------
// 5) RATE LIMITING (sorğu sayının məhdudlaşdırılması)
// ---------------------------------------------------------------------------
static string ClientKey(HttpContext http) =>
    http.User.Identity?.IsAuthenticated == true
        ? "user:" + (http.User.FindFirst("sub")?.Value ?? "unknown")
        : "ip:" + (http.Connection.RemoteIpAddress?.ToString() ?? "unknown");

builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;

    options.OnRejected = async (context, ct) =>
    {
        var http = context.HttpContext;
        if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter))
            http.Response.Headers.RetryAfter = ((int)Math.Ceiling(retryAfter.TotalSeconds)).ToString();

        http.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("RateLimiting")
            .LogWarning("Rate limit exceeded: {Endpoint} by {Client}", http.GetEndpoint()?.DisplayName, ClientKey(http));

        var problem = new ProblemDetails { Status = 429, Title = "Too many requests. Try again later." };
        problem.Extensions["code"] = "rate_limited";
        await http.Response.WriteAsJsonAsync(problem, (JsonSerializerOptions?)null, "application/problem+json", ct);
    };

    // Qeydiyyat/giriş: IP ünvanı başına (hələ istifadəçi tanınmır)
    options.AddPolicy(RateLimitPolicies.Auth, http =>
    {
        var rule = http.RequestServices.GetRequiredService<IOptions<RateLimitSettings>>().Value.Auth;
        return RateLimitPartition.GetFixedWindowLimiter("auth:" + ClientKey(http), _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = rule.PermitLimit, Window = TimeSpan.FromSeconds(rule.WindowSeconds), QueueLimit = 0
        });
    });

    // Rezervasiya əməliyyatları: istifadəçi başına
    options.AddPolicy(RateLimitPolicies.Booking, http =>
    {
        var rule = http.RequestServices.GetRequiredService<IOptions<RateLimitSettings>>().Value.Booking;
        return RateLimitPartition.GetFixedWindowLimiter("booking:" + ClientKey(http), _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = rule.PermitLimit, Window = TimeSpan.FromSeconds(rule.WindowSeconds), QueueLimit = 0
        });
    });
});

// ---------------------------------------------------------------------------
// 6) CONTROLLER-LƏR, GİRİŞ YOXLAMASI, XƏTA EMALI, SWAGGER
// ---------------------------------------------------------------------------
builder.Services.AddControllers(options => options.Filters.Add<ValidationFilter>())
    .ConfigureApiBehaviorOptions(options => options.InvalidModelStateResponseFactory = SafeValidationResponse.Create)
    .AddJsonOptions(options =>
    {
        // Sorğuda tanımadığımız sahə (məs. "role", "userId") varsa sorğu rədd edilir -> Mass Assignment-ə qarşı əlavə qat
        options.JsonSerializerOptions.UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow;
        options.JsonSerializerOptions.Converters.Add(new JsonStringEnumConverter());
    });
// Minimal API (lab) endpointləri üçün eyni enum qaydası
builder.Services.ConfigureHttpJsonOptions(options => options.SerializerOptions.Converters.Add(new JsonStringEnumConverter()));
builder.Services.AddValidatorsFromAssemblyContaining<Program>();

builder.Services.AddProblemDetails();
builder.Services.AddExceptionHandler<GlobalExceptionHandler>();

builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = 64 * 1024);   // 64 KB: böyük gövdələrlə DoS-a qarşı

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(c =>
{
    c.SwaggerDoc("v1", new OpenApiInfo
    {
        Title = "Secure Ticket Reservation API",
        Version = "v1",
        Description = "Təhlükəsiz bilet rezervasiyası API-si (Təhlükəsiz proqramlaşdırma, fərdi fəaliyyət, mövzu 8)."
    });
    c.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
    {
        Name = "Authorization",
        Type = SecuritySchemeType.Http,
        Scheme = "bearer",
        BearerFormat = "JWT",
        In = ParameterLocation.Header,
        Description = "Login endpointindən aldığınız tokeni yazın (Bearer sözü avtomatik əlavə olunur)."
    });
    c.AddSecurityRequirement(new OpenApiSecurityRequirement
    {
        [new OpenApiSecurityScheme { Reference = new OpenApiReference { Type = ReferenceType.SecurityScheme, Id = "Bearer" } }] = Array.Empty<string>()
    });
});

var app = builder.Build();

// ---------------------------------------------------------------------------
// 7) LAB REJİMİ YOXLAMASI: zəif endpointlər production-da heç vaxt açıla bilməz
// ---------------------------------------------------------------------------
var labEnabled = app.Configuration.GetValue<bool>("Lab:Enabled");
if (labEnabled && app.Environment.IsProduction())
    throw new InvalidOperationException("Lab:Enabled must not be true in the Production environment.");

// ---------------------------------------------------------------------------
// 8) MIDDLEWARE ARDICILLIĞI (sıra vacibdir)
// ---------------------------------------------------------------------------
app.UseExceptionHandler();   // gözlənilməz xətaları tutur -> GlobalExceptionHandler
app.UseStatusCodePages();    // 401/403/404 kimi cavabları da vahid formatda göstərir

if (!app.Environment.IsDevelopment() && !app.Environment.IsEnvironment("Testing"))
    app.UseHsts();           // brauzerə "bu sayta yalnız HTTPS ilə qoşul" deyir

if (!app.Environment.IsEnvironment("Testing"))
    app.UseHttpsRedirection();   // HTTP sorğusunu HTTPS-ə yönləndirir

app.Use(async (context, next) =>
{
    // Sadə təhlükəsizlik başlıqları
    var headers = context.Response.Headers;
    headers["X-Content-Type-Options"] = "nosniff";
    headers["X-Frame-Options"] = "DENY";
    headers["Referrer-Policy"] = "no-referrer";
    headers["Cache-Control"] = "no-store";
    await next();
});

app.UseSerilogRequestLogging();   // yalnız metod, yol, status və müddət (başlıqlar və gövdə YOX)

if (app.Environment.IsDevelopment() || app.Configuration.GetValue<bool>("Swagger:Enabled"))
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseAuthentication();
app.UseRateLimiter();    // autentifikasiyadan SONRA: istifadəçi başına limit üçün kimlik lazımdır
app.UseAuthorization();

app.MapControllers();
if (labEnabled) app.MapLabEndpoints();

// ---------------------------------------------------------------------------
// 9) VERİLƏNLƏR BAZASININ HAZIRLANMASI VƏ İLK ADMİN
// ---------------------------------------------------------------------------
await using (var scope = app.Services.CreateAsyncScope())
{
    if (app.Configuration.GetValue("Database:AutoMigrate", true))
        await scope.ServiceProvider.GetRequiredService<AppDbContext>().Database.MigrateAsync();

    await AdminSeeder.SeedAsync(scope.ServiceProvider, app.Configuration);
}

app.Run();

// Test layihəsinin tətbiqi işə sala bilməsi üçün
public partial class Program;
