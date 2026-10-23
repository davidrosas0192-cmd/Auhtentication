namespace AuthApi.Application.Common;

internal static class NotificationTemplates
{
    public static (string Subject, string Body) Otp(string code, int expirationMinutes, string purposeLabel) =>
        ($"Tu código de verificación ({purposeLabel})",
         $"Tu código de verificación es {code}. Expira en {expirationMinutes} minutos. Si no lo solicitaste, ignora este mensaje.");

    public static string OtpSms(string code, int expirationMinutes) =>
        $"Tu código de verificación es {code}. Expira en {expirationMinutes} min.";

    public static (string Subject, string Body) PasswordReset(string link, int expirationMinutes) =>
        ("Restablece tu password",
         $"Recibimos una solicitud para restablecer tu password. Usa este enlace (válido {expirationMinutes} minutos y de un solo uso): {link}\n" +
         "Si no lo solicitaste, ignora este mensaje.");
}
