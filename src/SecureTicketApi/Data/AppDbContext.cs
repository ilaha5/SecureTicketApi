using Microsoft.EntityFrameworkCore;
using SecureTicketApi.Domain;

namespace SecureTicketApi.Data;

public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<User> Users => Set<User>();
    public DbSet<TicketEvent> Events => Set<TicketEvent>();
    public DbSet<Seat> Seats => Set<Seat>();
    public DbSet<Reservation> Reservations => Set<Reservation>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        b.Entity<User>(e =>
        {
            e.ToTable("Users");
            e.HasKey(x => x.Id);
            e.Property(x => x.Email).HasMaxLength(254).IsRequired();
            e.HasIndex(x => x.Email).IsUnique();                       // eyni e-poçt ikinci dəfə qeydiyyatdan keçə bilməz
            e.Property(x => x.PasswordHash).HasMaxLength(512).IsRequired();
            e.Property(x => x.Role).HasConversion<string>().HasMaxLength(16).IsRequired();
        });

        b.Entity<TicketEvent>(e =>
        {
            e.ToTable("Events");
            e.HasKey(x => x.Id);
            e.Property(x => x.Name).HasMaxLength(200).IsRequired();
            e.Property(x => x.Venue).HasMaxLength(200).IsRequired();
            e.HasMany(x => x.Seats).WithOne(s => s.Event).HasForeignKey(s => s.EventId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<Seat>(e =>
        {
            e.ToTable("Seats", t =>
            {
                // Verilənlər bazası səviyyəsində "son müdafiə xətti": yerin sahələri bir-biri ilə uyğun olmalıdır.
                // Məsələn "Boş" yerin sahibi ola bilməz, "Tutulmuş" yerin bitmə vaxtı mütləq olmalıdır.
                t.HasCheckConstraint("CK_Seats_State",
                    "(\"Status\" = 'Available' AND \"ReservationId\" IS NULL AND \"HeldByUserId\" IS NULL AND \"HoldExpiresAtUtc\" IS NULL) " +
                    "OR (\"Status\" = 'Held' AND \"ReservationId\" IS NOT NULL AND \"HeldByUserId\" IS NOT NULL AND \"HoldExpiresAtUtc\" IS NOT NULL) " +
                    "OR (\"Status\" = 'Booked' AND \"ReservationId\" IS NOT NULL AND \"HeldByUserId\" IS NOT NULL AND \"HoldExpiresAtUtc\" IS NULL)");
            });
            e.HasKey(x => x.Id);
            e.Property(x => x.Label).HasMaxLength(8).IsRequired();
            e.Property(x => x.Status).HasConversion<string>().HasMaxLength(16).IsRequired();
            e.HasIndex(x => new { x.EventId, x.Label }).IsUnique();     // bir tədbirdə eyni nömrəli iki yer olmaz
        });

        b.Entity<Reservation>(e =>
        {
            e.ToTable("Reservations");
            e.HasKey(x => x.Id);
            e.Property(x => x.Status).HasConversion<string>().HasMaxLength(16).IsRequired();
            e.HasOne(x => x.Seat).WithMany().HasForeignKey(x => x.SeatId).OnDelete(DeleteBehavior.Restrict);
            e.HasOne<User>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Restrict);
            e.HasIndex(x => new { x.UserId, x.Status });
            e.HasIndex(x => new { x.SeatId, x.Status });
        });
    }
}
