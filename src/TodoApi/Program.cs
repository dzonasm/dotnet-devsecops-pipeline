// Minimal ASP.NET Core Web API host.
// This project is INTENTIONALLY VULNERABLE for educational DevSecOps testing.
var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();

var app = builder.Build();

app.MapControllers();
app.MapGet("/", () => "TodoApi (intentionally vulnerable demo). Do not deploy.");

app.Run();
