using System.Text.Json;
using System.Text.Json.Serialization;

namespace MeruDevTools.Host;

/// <summary>
/// JSON options that make the managed models round-trip byte-compatibly with the
/// Rust <c>meru_abi</c> serde types: snake_case field names, PascalCase string
/// enums, case-insensitive reads, and omission of null optionals.
/// </summary>
public static class MeruJson
{
    public static JsonSerializerOptions Options { get; } = Build();

    private static JsonSerializerOptions Build()
    {
        var o = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
            PropertyNameCaseInsensitive = true,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        };
        // Enum variants match the Rust names verbatim (e.g. "Hypervisor", "MappedImage").
        o.Converters.Add(new JsonStringEnumConverter(namingPolicy: null, allowIntegerValues: false));
        return o;
    }

    public static string Serialize<T>(T value) => JsonSerializer.Serialize(value, Options);

    public static T Deserialize<T>(string json) =>
        JsonSerializer.Deserialize<T>(json, Options)
        ?? throw new MeruException($"failed to deserialize {typeof(T).Name} from: {json}");
}

/// <summary>Raised when the native host returns an error payload or a call fails.</summary>
public sealed class MeruException : Exception
{
    public MeruException(string message) : base(message) { }
}
