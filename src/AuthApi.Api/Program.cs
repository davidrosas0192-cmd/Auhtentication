using System.Text.Json.Serialization;
using AuthApi.Api.Controllers;
using AuthApi.Api.Infrastructure;
using AuthApi.Application;
using AuthApi.Application.Abstractions;
using AuthApi.Infrastructure;
using AuthApi.Infrastructure.Persistence;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;

var builder = WebApplication.CreateBuilder(args);
var configuration = builder.Configuration;
var environment = builder.Environment;
var isLocalEnvironment = environment.IsDevelopment() || environment.IsEnvironment("Testing");

builder.Services.AddApplication(configuration);
builder.Services.AddInfrastructure(configuration, allowDevelopmentProviders: isLocalEnvironment);

builder.Services.AddHttpContextAccessor();
builder.Services.AddScoped<ICurrentRequest, HttpCurrentRequest>();
builder.Services.AddSingleton<RefreshCookieWriter>();
builder.Services.AddScoped<SsoEnabledFilter>();

builder.Services.AddControllers(options => options.Filters.Add<FluentValidationFilter>())
    .AddJsonOptions(options =>
    {
        options.JsonSerializerOptions.DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull;
        options.JsonSerializerOptions.Converters.Add(new JsonStringEnumConverter());
    });

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer();
builder.Services.ConfigureOptions<ConfigureJwtBearer>();
builder.Services.AddSingleton<IAuthorizationHandler, PurposeAuthorizationHandler>();
builder.Services.AddSingleton<IConfigureOptions<AuthorizationOptions>, ConfigureAuthorization>();
builder.Services.AddAuthorization();

builder.Services.AddExceptionHandler<ProblemDetailsExceptionHandler>();
builder.Services.AddProblemDetails();
builder.Services.AddAuthRateLimiting(configuration);

var allowedOrigins = configuration.GetSection("Cors:AllowedOrigins").Get<string[]>() ?? [];
builder.Services.AddCors(options => options.AddDefaultPolicy(policy =>
{
    if (allowedOrigins.Length > 0)
        policy.WithOrigins(allowedOrigins).AllowAnyHeader().AllowAnyMethod().AllowCredentials();
}));

if (environment.IsDevelopment())
    builder.Services.AddAuthSwagger();

var app = builder.Build();

app.UseExceptionHandler();
app.UseStatusCodePages();
if (!environment.IsDevelopment())
    app.UseHsts();
app.UseHttpsRedirection();

app.Use(async (context, next) =>
{
    context.Response.Headers.CacheControl = "no-store";
    context.Response.Headers.XContentTypeOptions = "nosniff";
    await next();
});

if (environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseCors();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();

await app.Services.GetRequiredService<DatabaseInitializer>().InitializeAsync(
    applyMigrations: configuration.GetValue<bool>("Database:ApplyMigrationsOnStartup"),
    allowDefaultAdminPassword: isLocalEnvironment);

await app.RunAsync();

public partial class Program;
