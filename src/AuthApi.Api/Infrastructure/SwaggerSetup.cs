using System.Text.Json.Nodes;
using AuthApi.Application.Auth;
using AuthApi.Application.Mfa;
using AuthApi.Application.Users;
using Microsoft.OpenApi;
using Swashbuckle.AspNetCore.SwaggerGen;

namespace AuthApi.Api.Infrastructure;

public static class SwaggerSetup
{
    public static IServiceCollection AddAuthSwagger(this IServiceCollection services)
    {
        services.AddEndpointsApiExplorer();
        services.AddSwaggerGen(options =>
        {
            options.SwaggerDoc("v1", new OpenApiInfo
            {
                Title = "Auth API",
                Version = "v1",
                Description = "Autenticación centralizada: password + MFA (OTP Email/SMS, FIDO2), rotación de JWT y gestión de usuarios por rol."
            });

            options.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
            {
                Type = SecuritySchemeType.Http,
                Scheme = "bearer",
                BearerFormat = "JWT",
                Description = "Access token o token de propósito (mfaLoginToken, passwordChangeToken, enrollmentToken) según el endpoint."
            });
            options.AddSecurityRequirement(document => new OpenApiSecurityRequirement
            {
                [new OpenApiSecuritySchemeReference("Bearer", document)] = []
            });

            foreach (var assembly in new[] { typeof(Program).Assembly, typeof(LoginRequest).Assembly })
            {
                var xml = Path.Combine(AppContext.BaseDirectory, $"{assembly.GetName().Name}.xml");
                if (File.Exists(xml)) options.IncludeXmlComments(xml);
            }

            options.SchemaFilter<ExamplesSchemaFilter>();
        });
        return services;
    }
}

/// <summary>Ejemplos de request/response para los contratos principales (SDD §9).</summary>
internal sealed class ExamplesSchemaFilter : ISchemaFilter
{
    private static readonly Dictionary<Type, string> Examples = new()
    {
        [typeof(LoginRequest)] = """{"username":"jdoe","password":"S3cure!Passw0rd"}""",
        [typeof(ChangeTemporaryPasswordRequest)] = """{"newPassword":"N3w!Secure#Pass"}""",
        [typeof(ForgotPasswordRequest)] = """{"username":"jdoe"}""",
        [typeof(ResetPasswordRequest)] = """{"token":"eyJhbGciOi...","newPassword":"N3w!Secure#Pass"}""",
        [typeof(AuthResponse)] = """{"status":"Authenticated","accessToken":"eyJhbGciOi...","accessTokenExpiresAt":"2026-10-22T20:30:00Z"}""",
        [typeof(MfaSendRequest)] = """{"channel":"Sms"}""",
        [typeof(MfaVerifyRequest)] = """{"code":"123456"}""",
        [typeof(ChannelSetupStartRequest)] = """{"destination":"+15551234567"}""",
        [typeof(ChannelSetupCompleteRequest)] = """{"code":"123456"}""",
        [typeof(EnrollmentFinishResponse)] = """{"status":"Authenticated","accessToken":"eyJhbGciOi...","accessTokenExpiresAt":"2026-10-22T20:30:00Z","recoveryCodes":["12345678","23456789","34567890","45678901","56789012","67890123","78901234","89012345"]}""",
        [typeof(UseRecoveryCodeRequest)] = """{"username":"jdoe","code":"12345678"}""",
        [typeof(CreateUserRequest)] = """{"username":"jdoe","email":"jdoe@example.com","firstName":"John","lastName":"Doe","role":"User"}""",
        [typeof(UpdateUserRequest)] = """{"email":"jdoe@example.com","firstName":"John","lastName":"Doe","isSsoEnabled":false}"""
    };

    public void Apply(IOpenApiSchema schema, SchemaFilterContext context)
    {
        if (schema is OpenApiSchema concrete && Examples.TryGetValue(context.Type, out var json))
            concrete.Example = JsonNode.Parse(json);
    }
}
