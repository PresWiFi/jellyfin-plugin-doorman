using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Mvc;

namespace Jellyfin.Plugin.Doorman.Api;

/// <summary>
/// JSON responses with fixed property names (as declared in C#). Jellyfin's formatters switch between
/// camelCase and PascalCase depending on the client's Accept header, and Doorman's pages need one shape.
/// </summary>
internal static class ApiJson
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = null,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        Converters = { new JsonStringEnumConverter() },
    };

    public static ContentResult Result(object value, int status = 200) => new()
    {
        Content = JsonSerializer.Serialize(value, Options),
        ContentType = "application/json; charset=utf-8",
        StatusCode = status,
    };
}
