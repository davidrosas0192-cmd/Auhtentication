namespace AuthApi.Domain.Exceptions;

/// <summary>Violación de una invariante de dominio (SDD §4).</summary>
public sealed class BusinessRuleException(string message) : Exception(message);
