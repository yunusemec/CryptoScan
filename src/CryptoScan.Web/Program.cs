using System.Text;
using System.Text.Json;
using CryptoScan.Web;

// CryptoScan web arayüzü (K-41): yerel makinede çalışan tek sayfalık demo.
// Varsayılan olarak yalnızca 127.0.0.1'i dinler; kod makineden çıkmaz (LLM de yerel Ollama).
try
{
    Console.OutputEncoding = Encoding.UTF8;
}
catch (IOException)
{
}

var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    // Sayfa ve appsettings.json çıktı klasöründen okunur; dotnet run hangi klasörden çağrılırsa çağrılsın bulunur.
    ContentRootPath = AppContext.BaseDirectory,
});

if (string.IsNullOrEmpty(builder.Configuration["urls"]) && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("ASPNETCORE_URLS")))
{
    builder.WebHost.UseUrls("http://127.0.0.1:5080");
}

builder.Services.ConfigureHttpJsonOptions(options =>
{
    options.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
    options.SerializerOptions.Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping;
});
builder.Services.AddSingleton(WebSettings.Load(builder.Configuration));
builder.Services.AddSingleton<AnalysisService>(services => new AnalysisService(services.GetRequiredService<WebSettings>()));

var app = builder.Build();

app.UseDefaultFiles();
app.UseStaticFiles();

app.MapGet("/api/status", async (AnalysisService service, CancellationToken token) => Results.Ok(new
{
    version = typeof(AnalysisService).Assembly.GetName().Version?.ToString(3),
    llm = await service.LlmStatusAsync(token),
    samples = service.Samples().Count,
}));

app.MapGet("/api/sample", (AnalysisService service) => Results.Ok(service.Samples()));

app.MapPost("/api/scan", async (ScanInput input, AnalysisService service, CancellationToken token) =>
    await Guard(() => service.ScanAsync(input, token)));

app.MapPost("/api/fix", async (FixInput input, AnalysisService service, CancellationToken token) =>
    await Guard(() => service.FixAsync(input, token)));

app.Logger.LogInformation("CryptoScan web arayüzü: {Urls}", string.Join(", ", app.Urls.DefaultIfEmpty("http://127.0.0.1:5080")));
app.Run();

static async Task<IResult> Guard<T>(Func<Task<T>> action)
{
    try
    {
        return Results.Ok(await action());
    }
    catch (InputException exception)
    {
        return Results.BadRequest(new { error = exception.Message });
    }
}
