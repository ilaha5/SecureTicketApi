using System.Security.Claims;
using FluentValidation;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

namespace SecureTicketApi.Infrastructure;

// ---------------------------------------------------------------------------
// 1) JWT-dən istifadəçi kimliyinin götürülməsi
// ---------------------------------------------------------------------------
public static class ClaimsExtensions
{
    /// <summary>
    /// İstifadəçinin kimliyi YALNIZ imzalanmış JWT tokenin "sub" iddiasından götürülür.
    /// Sorğunun gövdəsindən, başlığından və ya URL-dən götürülmür -> başqası adından əməliyyat mümkün deyil.
    /// </summary>
    public static Guid GetUserId(this ClaimsPrincipal principal)
    {
        var value = principal.FindFirstValue("sub");
        return Guid.TryParse(value, out var id)
            ? id
            : throw new InvalidOperationException("Authenticated request without a valid 'sub' claim.");
    }
}

// ---------------------------------------------------------------------------
// 2) Jurnal (log) üçün həssas məlumatların maskalanması
// ---------------------------------------------------------------------------
public static class LogMasking
{
    /// <summary>
    /// E-poçtu jurnala tam yazmırıq: yalnız birinci simvol qalır (a***@***).
    /// Birinci simvol hərf/rəqəm deyilsə, yeni sətir kimi simvollarla "log forging" (CWE-117) mümkün olmasın deyə ulduz qoyulur.
    /// </summary>
    public static string MaskEmail(string? email)
    {
        if (string.IsNullOrWhiteSpace(email)) return "(empty)";
        var first = char.IsLetterOrDigit(email[0]) ? email[0] : '*';
        return $"{first}***@***";
    }
}

// ---------------------------------------------------------------------------
// 3) Bütün controller-lərin ortaq bazası: vahid formatda xəta cavabı (RFC 7807 ProblemDetails)
// ---------------------------------------------------------------------------
public abstract class ApiControllerBase : ControllerBase
{
    protected ObjectResult ApiProblem(int status, string code, string title)
    {
        var problem = new ProblemDetails { Status = status, Title = title };
        problem.Extensions["code"] = code;
        return new ObjectResult(problem) { StatusCode = status, ContentTypes = { "application/problem+json" } };
    }
}

// ---------------------------------------------------------------------------
// 4) FluentValidation-ı bütün sorğulara avtomatik tətbiq edən filtr
// ---------------------------------------------------------------------------
public sealed class ValidationFilter(IServiceProvider services) : IAsyncActionFilter
{
    public async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        foreach (var argument in context.ActionArguments.Values)
        {
            if (argument is null) continue;

            // Hər sorğu modeli üçün uyğun "validator" varsa tapılır və işə salınır
            var validatorType = typeof(IValidator<>).MakeGenericType(argument.GetType());
            if (services.GetService(validatorType) is not IValidator validator) continue;

            var result = await validator.ValidateAsync(new ValidationContext<object>(argument), context.HttpContext.RequestAborted);
            if (result.IsValid) continue;

            foreach (var error in result.Errors)
                context.ModelState.AddModelError(error.PropertyName, error.ErrorMessage);

            context.Result = new BadRequestObjectResult(new ValidationProblemDetails(context.ModelState)
            {
                Status = StatusCodes.Status400BadRequest,
                Title = "One or more validation errors occurred."
            });
            return;
        }

        await next();
    }
}

// ---------------------------------------------------------------------------
// 5) Təhlükəsiz xəta emalı: gözlənilməz xətada istifadəçiyə yalnız ümumi mesaj və traceId verilir.
//    Stack trace, SQL mətni, server yolları, konfiqurasiya KİMİ DETALLAR KƏNARA ÇIXMIR; yalnız server jurnalına yazılır.
// ---------------------------------------------------------------------------
public sealed class GlobalExceptionHandler(ILogger<GlobalExceptionHandler> logger, IProblemDetailsService problemDetails) : IExceptionHandler
{
    public async ValueTask<bool> TryHandleAsync(HttpContext httpContext, Exception exception, CancellationToken cancellationToken)
    {
        logger.LogError(exception, "Unhandled exception. TraceId={TraceId}", httpContext.TraceIdentifier);

        httpContext.Response.StatusCode = StatusCodes.Status500InternalServerError;

        var problem = new ProblemDetails
        {
            Status = StatusCodes.Status500InternalServerError,
            Title = "An unexpected error occurred."
        };
        problem.Extensions["code"] = "internal_error";
        problem.Extensions["traceId"] = httpContext.TraceIdentifier;

        return await problemDetails.TryWriteAsync(new ProblemDetailsContext { HttpContext = httpContext, ProblemDetails = problem });
    }
}

// ---------------------------------------------------------------------------
// Yanlış sorğu (məs. pozuq JSON, naməlum sahə) üçün TƏHLÜKƏSİZ 400 cavabı.
// Standart cavab JSON parser-in daxili mesajını və .NET tip adını (namespace, sinif) göstərirdi.
// Burada isə istisnadan gələn mətnlər ümumi mesajla əvəz olunur, yalnız bizim yazdığımız
// doğrulama mesajları olduğu kimi qalır. (JSON parser-in mətnləri "$" ilə başlayan açarlarla gəlir.)
// ---------------------------------------------------------------------------
public static class SafeValidationResponse
{
    private const string GenericMessage = "The value is invalid or the field is not allowed.";

    public static IActionResult Create(ActionContext context)
    {
        var errors = new Dictionary<string, string[]>();
        foreach (var (key, entry) in context.ModelState)
        {
            if (entry.Errors.Count == 0) continue;

            // JSON oxuma xətalarının açarı "$" ilə başlayır ("$", "$.role" kimi). Onların mətnini JSON parser yazır
            // və daxili tip adlarını göstərə bilər, ona görə hamısı ümumi mesajla əvəz olunur.
            var fromJsonParser = key.StartsWith('$');

            errors[key] = entry.Errors
                .Select(e => !fromJsonParser && e.Exception is null && !string.IsNullOrWhiteSpace(e.ErrorMessage) ? e.ErrorMessage : GenericMessage)
                .Distinct()
                .ToArray();
        }

        var problem = new ValidationProblemDetails(errors)
        {
            Status = StatusCodes.Status400BadRequest,
            Title = "One or more validation errors occurred."
        };
        problem.Extensions["traceId"] = System.Diagnostics.Activity.Current?.Id ?? context.HttpContext.TraceIdentifier;
        return new BadRequestObjectResult(problem);
    }
}
