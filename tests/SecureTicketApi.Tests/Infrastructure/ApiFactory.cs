using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Time.Testing;
using Npgsql;
using Serilog.Core;

namespace SecureTicketApi.Tests.Infrastructure;

/// <summary>
/// Testlər üçün tətbiqi yaddaşda işə salır. Hər fabrik ÖZ verilənlər bazasını (ticket_test_xxx) yaradır və sonda silir.
/// Verilənlər bazası MOCK deyil: real PostgreSQL işlədilir, çünki race condition yalnız real DB-də görünür.
/// </summary>
public sealed class ApiFactory : WebApplicationFactory<Program>
{
    public const string JwtKey = "test-only-signing-key-0123456789-abcdefghijklmnop";   // yalnız testlər üçün, heç bir real sistemdə istifadə olunmur
    public const string TestPassword = "Str0ng-Test-Passw0rd!";

    private readonly string _databaseName = "ticket_test_" + Guid.NewGuid().ToString("N");

    public FakeTimeProvider Time { get; } = new(DateTimeOffset.UtcNow);
    public InMemoryLogSink Logs { get; } = new();
    public string ConnectionString { get; }

    /// <summary>Alt siniflar bu parametrləri dəyişib xüsusi hallar (kiçik rate limit, açarsız başlanğıc və s.) yarada bilər.</summary>
    protected virtual Dictionary<string, string?> Overrides => new();
    protected virtual string EnvironmentName => "Testing";

    // xUnit "class fixture" tək, parametrsiz konstruktor tələb edir
    public ApiFactory()
    {
        ConnectionString = TestSettings.BuildDatabaseConnection(_databaseName);
        TestSettings.CreateDatabase(_databaseName);
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment(EnvironmentName);

        builder.ConfigureAppConfiguration((_, config) =>
        {
            var settings = new Dictionary<string, string?>
            {
                ["ConnectionStrings:Default"] = ConnectionString,
                ["Jwt:Key"] = JwtKey,
                ["Cleanup:Enabled"] = "false",                    // testlərdə arxa plan təmizləyicisi söndürülür (əl ilə çağırılır)
                ["Lab:Enabled"] = "true",                         // zəif endpointlər yalnız testlərdə açılır
                ["Lab:DelayMs"] = "200",
                ["RateLimiting:Auth:PermitLimit"] = "10000",      // adi testlər limitə düşməsin
                ["RateLimiting:Booking:PermitLimit"] = "10000"
            };
            foreach (var (key, value) in Overrides) settings[key] = value;
            config.AddInMemoryCollection(settings);
        });

        builder.ConfigureServices(services =>
        {
            services.RemoveAll<TimeProvider>();
            services.AddSingleton<TimeProvider>(Time);            // saxta saat: müddəti "sürətləndirmək" üçün
            services.AddSingleton<ILogEventSink>(Logs);           // Serilog hadisələrini yaddaşda toplayır
        });
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing) TestSettings.DropDatabase(_databaseName);
    }
}

/// <summary>Jurnala yazılan mətnləri yaddaşda saxlayır ki, testlər "parol jurnalda var?" sualını yoxlaya bilsin.</summary>
public sealed class InMemoryLogSink : ILogEventSink
{
    private readonly List<string> _messages = new();
    private readonly object _lock = new();

    public void Emit(Serilog.Events.LogEvent logEvent)
    {
        var text = logEvent.RenderMessage();
        if (logEvent.Exception is not null) text += " | " + logEvent.Exception;
        // Strukturlaşdırılmış xassələrin dəyərləri də yoxlanılsın
        foreach (var property in logEvent.Properties) text += $" | {property.Key}={property.Value}";
        lock (_lock) _messages.Add(text);
    }

    public string[] Snapshot() { lock (_lock) return _messages.ToArray(); }
}

/// <summary>Test verilənlər bazası ilə əlaqə məlumatları. Parol kodda YOXDUR: mühit dəyişəni və ya user-secrets.</summary>
public static class TestSettings
{
    private static readonly IConfiguration Config = new ConfigurationBuilder()
        .AddUserSecrets(typeof(TestSettings).Assembly, optional: true)
        .AddEnvironmentVariables()
        .Build();

    /// <summary>Administrator bağlantısı (CREATE DATABASE hüququ olan istifadəçi). Məsələn: Host=localhost;Username=ticket;Password=...;Database=postgres</summary>
    private static string AdminConnection =>
        Config["TEST_DB_CONNECTION"] ?? Config["TestDb:AdminConnection"]
        ?? throw new InvalidOperationException(
            "Test database connection is not configured. Set the TEST_DB_CONNECTION environment variable or run: " +
            "dotnet user-secrets set \"TestDb:AdminConnection\" \"Host=localhost;Port=5432;Username=ticket;Password=<password>;Database=postgres\"");

    public static string BuildDatabaseConnection(string database) =>
        new NpgsqlConnectionStringBuilder(AdminConnection) { Database = database, Pooling = true, MaxPoolSize = 30 }.ConnectionString;

    public static void CreateDatabase(string name)
    {
        using var connection = new NpgsqlConnection(AdminConnection);
        connection.Open();
        using var command = new NpgsqlCommand($"CREATE DATABASE \"{name}\"", connection);
        command.ExecuteNonQuery();
    }

    public static void DropDatabase(string name)
    {
        try
        {
            NpgsqlConnection.ClearAllPools();
            using var connection = new NpgsqlConnection(AdminConnection);
            connection.Open();
            using var command = new NpgsqlCommand($"DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)", connection);
            command.ExecuteNonQuery();
        }
        catch
        {
            // təmizləmə uğursuz olarsa test nəticəsini pozmuruq
        }
    }
}
