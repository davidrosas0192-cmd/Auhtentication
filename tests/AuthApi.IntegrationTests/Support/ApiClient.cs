using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace AuthApi.IntegrationTests.Support;

public sealed record ApiResponse(HttpStatusCode Status, JsonElement Json, HttpResponseHeaders Headers)
{
    public string? Str(string property) =>
        Json.ValueKind == JsonValueKind.Object && Json.TryGetProperty(property, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString()
            : null;

    public bool Has(string property) =>
        Json.ValueKind == JsonValueKind.Object && Json.TryGetProperty(property, out var v) && v.ValueKind != JsonValueKind.Null;

    public string? SetCookieHeader =>
        Headers.TryGetValues("Set-Cookie", out var values) ? values.FirstOrDefault(v => v.StartsWith("rt=", StringComparison.Ordinal)) : null;

    public string? RefreshCookie
    {
        get
        {
            var header = SetCookieHeader;
            if (header is null) return null;
            var value = header["rt=".Length..].Split(';')[0];
            return value.Length == 0 ? null : value;
        }
    }

    public string AccessToken => Str("accessToken") ?? throw new InvalidOperationException($"Sin accessToken: {Json}");
}

public sealed class ApiClient(HttpClient http)
{
    public async Task<ApiResponse> SendAsync(HttpMethod method, string url, object? body = null, string? bearer = null, string? refreshCookie = null)
    {
        using var request = new HttpRequestMessage(method, url);
        if (body is not null) request.Content = JsonContent.Create(body);
        if (bearer is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        if (refreshCookie is not null) request.Headers.Add("Cookie", $"rt={refreshCookie}");

        using var response = await http.SendAsync(request);
        var text = await response.Content.ReadAsStringAsync();
        var json = default(JsonElement);
        if (!string.IsNullOrWhiteSpace(text))
        {
            try { json = JsonDocument.Parse(text).RootElement.Clone(); }
            catch (JsonException) { /* cuerpo no JSON (p.ej. XML de metadata) */ }
        }

        return new ApiResponse(response.StatusCode, json, response.Headers);
    }

    public Task<ApiResponse> PostAsync(string url, object? body = null, string? bearer = null, string? refreshCookie = null) =>
        SendAsync(HttpMethod.Post, url, body ?? new { }, bearer, refreshCookie);

    public Task<ApiResponse> GetAsync(string url, string? bearer = null) => SendAsync(HttpMethod.Get, url, null, bearer);

    public Task<ApiResponse> PutAsync(string url, object body, string? bearer = null) => SendAsync(HttpMethod.Put, url, body, bearer);

    public Task<ApiResponse> DeleteAsync(string url, string? bearer = null) => SendAsync(HttpMethod.Delete, url, null, bearer);

    public Task<ApiResponse> LoginAsync(string username, string password = AuthApiFactory.StrongPassword) =>
        PostAsync("/api/auth/login", new { username, password });

    public async Task<string> AccessTokenAsync(string username, string password = AuthApiFactory.StrongPassword)
    {
        var response = await LoginAsync(username, password);
        Assert.Equal(HttpStatusCode.OK, response.Status);
        return response.AccessToken;
    }
}
