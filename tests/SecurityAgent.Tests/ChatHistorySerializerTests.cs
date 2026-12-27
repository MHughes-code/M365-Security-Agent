using OpenAI.Responses;
using SecurityAgent.Services;
using System.Buffers;
using System.Text.Json;
using Xunit;

namespace SecurityAgent.Tests;

#pragma warning disable OPENAI001
public class ChatHistorySerializerTests
{
    [Fact]
    public void PreservesResponseItemsAndTheirWireFields()
    {
        using var fixture = JsonDocument.Parse("""
            [
              {"type":"message","role":"user","content":[{"type":"input_text","text":"Question"}]},
              {"type":"reasoning","id":"rs_test","status":"completed","summary":[{"type":"summary_text","text":"Summary"}],"encrypted_content":"opaque"},
              {"type":"message","id":"msg_test","role":"assistant","status":"completed","content":[
                {"type":"output_text","text":"First","annotations":[{"type":"url_citation","start_index":0,"end_index":5,"url":"https://example.invalid/","title":"Example"}]},
                {"type":"output_text","text":" second","annotations":[]}
              ]},
              {"type":"function_call","id":"fc_test","status":"completed","call_id":"call_test","name":"test_tool","arguments":"{}"},
              {"type":"function_call_output","call_id":"call_test","output":"Result"}
            ]
            """);
        var history = ChatHistorySerializer.Read(fixture.RootElement);
        using var actual = Encode(history);
        Assert.True(JsonElement.DeepEquals(fixture.RootElement, actual.RootElement), actual.RootElement.GetRawText());
    }

    internal static IList<ResponseItem> RoundTrip(IList<ResponseItem> history)
    {
        using var document = Encode(history);
        return ChatHistorySerializer.Read(document.RootElement);
    }

    private static JsonDocument Encode(IList<ResponseItem> history)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
            ChatHistorySerializer.Write(writer, history);
        return JsonDocument.Parse(buffer.WrittenMemory);
    }
}
#pragma warning restore OPENAI001
