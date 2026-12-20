namespace SecureTicketApi.Domain;

// ---------------------------------------------------------------------------
// Bu fayl verilənlər bazasındakı cədvəllərə uyğun gələn "entity" siniflərini
// saxlayır. Entity-lər API-nin cavabında birbaşa QAYTARILMIR: cavab üçün ayrıca
// DTO modelləri var (Dtos qovluğu). Beləliklə içəridəki sahələr kənara sızmır.
// ---------------------------------------------------------------------------

/// <summary>İstifadəçinin rolu. Admin tədbir yaradır, adi istifadəçi rezervasiya edir.</summary>
public enum UserRole { User = 0, Admin = 1 }

/// <summary>Yerin cari vəziyyəti: boş, müvəqqəti tutulub (hold) və ya təsdiqlənib (satılıb).</summary>
public enum SeatStatus { Available = 0, Held = 1, Booked = 2 }

/// <summary>Rezervasiyanın həyat dövrü: Pending -> Confirmed / Cancelled / Expired.</summary>
public enum ReservationStatus { Pending = 0, Confirmed = 1, Cancelled = 2, Expired = 3 }

public class User
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Email { get; set; } = "";          // həmişə kiçik hərflə saxlanılır
    public string PasswordHash { get; set; } = "";   // parol heş şəklində saxlanılır, açıq mətn YOXDUR
    public UserRole Role { get; set; } = UserRole.User;
    public DateTime CreatedAtUtc { get; set; }
}

public class TicketEvent
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public string Venue { get; set; } = "";
    public DateTime StartsAtUtc { get; set; }
    public Guid CreatedByUserId { get; set; }
    public DateTime CreatedAtUtc { get; set; }
    public List<Seat> Seats { get; set; } = new();
}

public class Seat
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid EventId { get; set; }
    public TicketEvent Event { get; set; } = null!;
    public string Label { get; set; } = "";          // məsələn: A12

    public SeatStatus Status { get; set; } = SeatStatus.Available;
    public Guid? HeldByUserId { get; set; }          // yeri tutan istifadəçi
    public Guid? ReservationId { get; set; }         // yeri tutan rezervasiya
    public DateTime? HoldExpiresAtUtc { get; set; }  // müvəqqəti tutma nə vaxt bitir
}

public class Reservation
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid SeatId { get; set; }
    public Seat Seat { get; set; } = null!;
    public Guid UserId { get; set; }                 // YALNIZ JWT-dən götürülür, sorğudan yox

    public ReservationStatus Status { get; set; } = ReservationStatus.Pending;
    public DateTime CreatedAtUtc { get; set; }
    public DateTime ExpiresAtUtc { get; set; }       // server tərəfindən hesablanır
    public DateTime? ConfirmedAtUtc { get; set; }
    public DateTime? CancelledAtUtc { get; set; }
}
