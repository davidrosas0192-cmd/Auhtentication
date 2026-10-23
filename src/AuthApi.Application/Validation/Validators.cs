using AuthApi.Application.Auth;
using AuthApi.Application.Mfa;
using AuthApi.Application.Passkeys;
using AuthApi.Application.Users;
using FluentValidation;
using System.Text.Json;

namespace AuthApi.Application.Validation;

internal static class Rules
{
    public const int MaxUsername = 100;
    public const int MaxEmail = 256;
    public const int MaxName = 100;
    public const int MaxAddress = 256;
    public const int MaxSecret = 1024;
    public const int MaxCode = 16;
}

public sealed class LoginRequestValidator : AbstractValidator<LoginRequest>
{
    public LoginRequestValidator()
    {
        RuleFor(x => x.Username).NotEmpty().MaximumLength(Rules.MaxUsername);
        RuleFor(x => x.Password).NotEmpty().MaximumLength(Rules.MaxSecret);
    }
}

public sealed class ChangeTemporaryPasswordRequestValidator : AbstractValidator<ChangeTemporaryPasswordRequest>
{
    public ChangeTemporaryPasswordRequestValidator() =>
        RuleFor(x => x.NewPassword).NotEmpty().MaximumLength(Rules.MaxSecret);
}

public sealed class ForgotPasswordRequestValidator : AbstractValidator<ForgotPasswordRequest>
{
    public ForgotPasswordRequestValidator() =>
        RuleFor(x => x.Username).NotEmpty().MaximumLength(Rules.MaxUsername);
}

public sealed class ResetPasswordRequestValidator : AbstractValidator<ResetPasswordRequest>
{
    public ResetPasswordRequestValidator()
    {
        RuleFor(x => x.Token).NotEmpty().MaximumLength(4096);
        RuleFor(x => x.NewPassword).NotEmpty().MaximumLength(Rules.MaxSecret);
    }
}

public sealed class MfaSendRequestValidator : AbstractValidator<MfaSendRequest>
{
    public MfaSendRequestValidator() =>
        RuleFor(x => x.Channel!.Value).IsInEnum().When(x => x.Channel.HasValue);
}

public sealed class MfaVerifyRequestValidator : AbstractValidator<MfaVerifyRequest>
{
    public MfaVerifyRequestValidator() =>
        RuleFor(x => x.Code).NotEmpty().MaximumLength(Rules.MaxCode).Matches(@"^\d+$").WithMessage("El código debe ser numérico.");
}

public sealed class Fido2AssertionRequestValidator : AbstractValidator<Fido2AssertionRequest>
{
    public Fido2AssertionRequestValidator() =>
        RuleFor(x => x.AssertionResponse).Must(e => e.ValueKind == JsonValueKind.Object).WithMessage("assertionResponse es requerido.");
}

public sealed class ChannelSetupStartRequestValidator : AbstractValidator<ChannelSetupStartRequest>
{
    public ChannelSetupStartRequestValidator() =>
        RuleFor(x => x.Destination).MaximumLength(Rules.MaxEmail);
}

public sealed class ChannelSetupCompleteRequestValidator : AbstractValidator<ChannelSetupCompleteRequest>
{
    public ChannelSetupCompleteRequestValidator() =>
        RuleFor(x => x.Code).NotEmpty().MaximumLength(Rules.MaxCode).Matches(@"^\d+$").WithMessage("El código debe ser numérico.");
}

public sealed class UseRecoveryCodeRequestValidator : AbstractValidator<UseRecoveryCodeRequest>
{
    public UseRecoveryCodeRequestValidator()
    {
        RuleFor(x => x.Username).NotEmpty().MaximumLength(Rules.MaxUsername);
        RuleFor(x => x.Code).NotEmpty().MaximumLength(Rules.MaxCode).Matches(@"^\d+$").WithMessage("El código debe ser numérico.");
    }
}

public sealed class RegisterPasskeyRequestValidator : AbstractValidator<RegisterPasskeyRequest>
{
    public RegisterPasskeyRequestValidator()
    {
        RuleFor(x => x.DeviceName).NotEmpty().MaximumLength(Rules.MaxName);
        RuleFor(x => x.AttestationResponse).Must(e => e.ValueKind == JsonValueKind.Object).WithMessage("attestationResponse es requerido.");
    }
}

public sealed class CreateUserRequestValidator : AbstractValidator<CreateUserRequest>
{
    public CreateUserRequestValidator()
    {
        RuleFor(x => x.Username).NotEmpty().Length(3, Rules.MaxUsername)
            .Matches(@"^[A-Za-z0-9._@+-]+$").WithMessage("El username solo admite letras, números y . _ @ + -");
        RuleFor(x => x.Email).NotEmpty().MaximumLength(Rules.MaxEmail).EmailAddress();
        RuleFor(x => x.FirstName).NotEmpty().MaximumLength(Rules.MaxName);
        RuleFor(x => x.LastName).NotEmpty().MaximumLength(Rules.MaxName);
        RuleFor(x => x.Password).MaximumLength(Rules.MaxSecret);
        RuleFor(x => x.Role).MaximumLength(50);
        RuleFor(x => x.AddressLine1).MaximumLength(Rules.MaxAddress);
        RuleFor(x => x.AddressLine2).MaximumLength(Rules.MaxAddress);
        RuleFor(x => x.City).MaximumLength(Rules.MaxName);
        RuleFor(x => x.State).MaximumLength(Rules.MaxName);
        RuleFor(x => x.ZipCode).MaximumLength(20);
        RuleFor(x => x.Country).MaximumLength(Rules.MaxName);
    }
}

public sealed class UpdateUserRequestValidator : AbstractValidator<UpdateUserRequest>
{
    public UpdateUserRequestValidator()
    {
        RuleFor(x => x.Email).NotEmpty().MaximumLength(Rules.MaxEmail).EmailAddress();
        RuleFor(x => x.FirstName).NotEmpty().MaximumLength(Rules.MaxName);
        RuleFor(x => x.LastName).NotEmpty().MaximumLength(Rules.MaxName);
        RuleFor(x => x.Role).MaximumLength(50);
        RuleFor(x => x.AddressLine1).MaximumLength(Rules.MaxAddress);
        RuleFor(x => x.AddressLine2).MaximumLength(Rules.MaxAddress);
        RuleFor(x => x.City).MaximumLength(Rules.MaxName);
        RuleFor(x => x.State).MaximumLength(Rules.MaxName);
        RuleFor(x => x.ZipCode).MaximumLength(20);
        RuleFor(x => x.Country).MaximumLength(Rules.MaxName);
    }
}

public sealed class ListUsersQueryValidator : AbstractValidator<ListUsersQuery>
{
    public ListUsersQueryValidator()
    {
        RuleFor(x => x.Page).GreaterThanOrEqualTo(1);
        RuleFor(x => x.PageSize).InclusiveBetween(1, 100);
        RuleFor(x => x.Search).MaximumLength(100);
    }
}
