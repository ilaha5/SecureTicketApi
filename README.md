# Təhlükəsiz bilet rezervasiyası API-si

**Fənn:** Təhlükəsiz proqramlaşdırma, fərdi fəaliyyət, mövzu 8.
**Texnologiyalar:** C#, ASP.NET Core Web API (.NET 10), PostgreSQL, Entity Framework Core, JWT, FluentValidation, Serilog, Swagger/OpenAPI, xUnit.

API boş yerlərin görüntülənməsini, rezervasiyanı, təsdiqi və ləğvi təmin edir. Layihənin əsas məqsədi təhlükəsizlikdir: eyni yerin paralel rezervasiyası (race condition), vaxtı bitmiş rezervasiyalar, başqasının rezervasiyasına müdaxilə (IDOR), yerlərin süni tutulması, sorğu sayının məhdudlaşdırılması və status keçidlərinə nəzarət.

## Qovluqlar

| Yol | Nə var |
|---|---|
| `src/SecureTicketApi` | API-nin mənbə kodu (controller-lər, servislər, verilənlər bazası modeli) |
| `src/SecureTicketApi/Lab` | **Qəsdən zəif** endpointlər. Yalnız göstəriş üçündür, standart olaraq söndürülüb |
| `tests/SecureTicketApi.Tests` | Təhlükəsizlik testləri (xUnit) |
| `docs/` | DFD, verilənlər bazası diaqramı, STRIDE cədvəli, testlərin real nəticələri (`docs/test-results`) |

## Quraşdırma (Windows, sıfırdan)

Aşağıdakı proqramlar lazımdır. Hamısı pulsuzdur.

1. **.NET 10 SDK** - https://dotnet.microsoft.com/download/dotnet/10.0 ünvanından "SDK" yükləyin və quraşdırın. Yoxlama: PowerShell-də `dotnet --version` yazın, `10.` ilə başlayan rəqəm görməlisiniz.
2. **Git** - https://git-scm.com/downloads
3. **PostgreSQL verilənlər bazası.** İki yoldan birini seçin:
   * **Docker Desktop ilə (asan):** Docker Desktop-u quraşdırın. Layihə qovluğunda `.env.example` faylını `.env` adı ilə kopyalayın, içindəki parolu dəyişin, sonra `docker compose up -d` yazın.
   * **Docker olmadan:** PostgreSQL 16-nı https://www.postgresql.org/download/windows/ ünvanından quraşdırın. Quraşdırma zamanı təyin etdiyiniz parolu yadda saxlayın. Sonra pgAdmin və ya `psql` ilə `ticket` adlı istifadəçi və `ticketdb` adlı baza yaradın.

## Məxfi məlumatların verilməsi

Parol və JWT açarı **kodda yazılmır** və Git-ə düşmür. Onlar "user-secrets" vasitəsilə yalnız sizin kompüterinizdə saxlanılır.

PowerShell-i layihənin ana qovluğunda açın və aşağıdakıları yazın (`<...>` yerlərini öz dəyərlərinizlə əvəz edin):

```powershell
cd src\SecureTicketApi

# 1) Verilənlər bazasına qoşulma sətri. Parol .env-dəki ilə eyni olmalıdır.
dotnet user-secrets set "ConnectionStrings:Default" "Host=localhost;Port=5432;Database=ticketdb;Username=ticket;Password=<baza-parolu>"

# 2) JWT imza açarı. İstənilən uzun (ən azı 32 simvol), təsadüfi mətn yazın.
dotnet user-secrets set "Jwt:Key" "<ən-azı-32-simvolluq-təsadüfi-mətn>"

# 3) İlk administratorun e-poçtu və parolu (parol ən azı 12 simvol olmalıdır).
dotnet user-secrets set "Seed:AdminEmail" "admin@example.com"
dotnet user-secrets set "Seed:AdminPassword" "<admin-parolu-12-simvoldan-uzun>"
```

## İşə salma

```powershell
cd src\SecureTicketApi
dotnet dev-certs https --trust     # yalnız ilk dəfə: HTTPS üçün test sertifikatı
dotnet run
```

Tətbiq işə düşəndə cədvəlləri özü yaradır. Konsolda ünvanlar görünəcək (məsələn `https://localhost:7xxx`). Brauzerdə **`/swagger`** ünvanını açın (məsələn `https://localhost:7xxx/swagger`).

### Swagger-də sınaq qaydası

1. `POST /api/auth/login` ilə administrator kimi daxil olun, cavabdakı `accessToken` dəyərini kopyalayın.
2. Səhifənin yuxarısındakı **Authorize** düyməsinə basın, tokeni yapışdırın.
3. `POST /api/events` ilə tədbir yaradın (məsələn `rowCount: 3`, `seatsPerRow: 12`).
4. `GET /api/events/{eventId}/seats` ilə yerlərin `id` dəyərlərini görün.
5. `POST /api/auth/register` ilə ikinci istifadəçi yaradın, login olun, tokeni dəyişin və `POST /api/reservations` ilə yer rezerv edin.

## Testlərin işə salınması

Testlər **real PostgreSQL** ilə işləyir. Hər test sinfi özünün müvəqqəti verilənlər bazasını yaradır və sonda silir; buna görə bazada `CREATE DATABASE` hüququ olan istifadəçi lazımdır (yuxarıdakı `ticket` istifadəçisinə bu hüququ verin: `ALTER ROLE ticket CREATEDB;`).

```powershell
cd tests\SecureTicketApi.Tests
dotnet user-secrets set "TestDb:AdminConnection" "Host=localhost;Port=5432;Username=ticket;Password=<baza-parolu>;Database=postgres"
cd ..\..
dotnet test --logger "console;verbosity=detailed"
```

Hər testin adı nəyi yoxladığını göstərir. `ZƏİFLİK:` ilə başlayanlar problemin mövcud olduğunu (zəif endpointdə), `MÜDAFİƏ:` ilə başlayanlar isə müdafiənin problemi aradan qaldırdığını sübut edir.

## Lab rejimi (zəif endpointlər)

Testlər `/lab/...` endpointlərini işlədir. Onları Swagger-də də görmək və əl ilə sınamaq üçün tətbiqi **"lab" profili** ilə işə salın:

```powershell
cd src\SecureTicketApi
dotnet run --launch-profile lab
```

Bu əmr (yalnız bu işə salma üçün) `Lab__Enabled=true` təyin edir. Swagger-də `/lab/vulnerable/...` (qəsdən zəif) və `/lab/secure/...` endpointləri görünəcək. **Production mühitində lab rejimi açılarsa tətbiq başlamır.** Onu heç vaxt real serverdə işə salmayın.

## Asılılıqların zəiflik yoxlaması

Layihədə istifadə olunan NuGet paketlərində (tranzitiv olanlar da daxil) məlum zəifliklərin olub-olmadığını bu əmr göstərir:

```powershell
dotnet list package --vulnerable --include-transitive
```

Normal nəticə: `has no vulnerable packages given the current sources`. Nəticələrin nümunəsi `docs/test-results/` qovluğundadır.

## Harada yoxlanılıb

Layihə .NET SDK 10.0.405 və PostgreSQL 16 ilə Linux mühitində build edilib və bütün testlər orada işlədilib. Windows-da eyni addımlar işləməlidir (README-dəki əmrlər Windows PowerShell üçün yazılıb), amma Windows-da ayrıca sınanmayıb.

## Təhlükəsizlik mexanizmlərinin qısa siyahısı

* **Atomar rezervasiya:** yoxlama və yazma tək SQL `UPDATE` əmrindədir, paralel sorğularda yalnız biri uğurlu olur.
* **Server tərəfindən müddət:** bütün müddətlər server saatı ilə hesablanır; vaxtı bitmiş rezervasiya təsdiqlənmir.
* **IDOR müdafiəsi:** bütün sorğular həm resurs id-si, həm də cari istifadəçi ilə süzülür.
* **Status keçidlərinə nəzarət:** icazəsiz keçid 409 qaytarır.
* **Rate limiting:** giriş IP başına, rezervasiya istifadəçi başına məhduddur (429).
* **Yerlərin süni tutulmasına qarşı:** istifadəçi başına maksimum 4 təsdiqlənməmiş rezervasiya.
* **JWT** (imza, issuer, audience, ömür), **rol əsaslı avtorizasiya**, **FluentValidation + DTO**, **parametrli SQL**, **təhlükəsiz xəta emalı**, **Serilog** (parolsuz, tokensiz), **user-secrets**, **HTTPS + HSTS**.
