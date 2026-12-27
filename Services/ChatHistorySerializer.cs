using OpenAI.Responses;
using System.ClientModel.Primitives;
using System.Text.Json;

namespace SecurityAgent.Services;

#pragma warning disable OPENAI001
internal static class ChatHistorySerializer
{
    private static readonly ModelReaderWriterOptions Wire = new("W");

    internal static void Write(Utf8JsonWriter writer, IList<ResponseItem> history)
    {
        writer.WriteStartArray();
        foreach (var item in history)
            writer.WriteRawValue(ModelReaderWriter.Write(item, Wire).ToMemory().Span);
        writer.WriteEndArray();
    }

    internal static IList<ResponseItem> Read(JsonElement history)
    {
        var items = new List<ResponseItem>();
        foreach (var item in history.EnumerateArray())
        {
            items.Add(ModelReaderWriter.Read<ResponseItem>(BinaryData.FromString(item.GetRawText()), Wire)
                ?? throw new JsonException("Missing response history item."));
        }
        return items;
    }
}
#pragma warning restore OPENAI001
