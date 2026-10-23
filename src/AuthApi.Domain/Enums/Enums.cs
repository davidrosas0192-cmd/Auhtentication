namespace AuthApi.Domain.Enums;

public enum MfaChannelType
{
    Email = 1,
    Sms = 2
}

public enum MfaPurpose
{
    Enrollment = 1,
    Login = 2
}

public enum Fido2TransactionType
{
    Registration = 1,
    Assertion = 2
}

public enum RevokedReason
{
    Rotated = 1,
    Logout = 2,
    LogoutAll = 3,
    ReuseDetected = 4,
    AdminRevoked = 5,
    PasswordChanged = 6,
    RecoveryCodeUsed = 7,
    Expired = 8,
    UserDeactivated = 9
}

public enum AuditAction
{
    LoginSuccess = 1,
    LoginFailed = 2,
    AccountLocked = 3,
    MfaEnrolled = 4,
    MfaChannelDisabled = 5,
    RecoveryCodeUsed = 6,
    RecoveryCodesGenerated = 7,
    UserCreated = 8,
    UserUpdated = 9,
    UserDeactivated = 10,
    UserActivated = 11,
    RoleChanged = 12,
    RefreshTokenRotated = 13,
    RefreshTokenRevoked = 14,
    RefreshTokenReuseDetected = 15,
    PasswordChanged = 16,
    PasswordResetRequested = 17,
    PasswordResetCompleted = 18,
    PasskeyRegistered = 19,
    PasskeyRemoved = 20
}
