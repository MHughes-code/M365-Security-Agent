namespace SecurityAgent.Bot;

public static class ConversationRules
{
    public static bool IsPersonalChat(string? conversationType) =>
        string.Equals(conversationType, "personal", StringComparison.OrdinalIgnoreCase);
}
