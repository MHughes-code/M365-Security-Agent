namespace SecurityAgent.Services;

internal sealed class TurnProgress
{
    public List<UploadedReport> UploadedReports { get; } = [];

    internal sealed class UploadedReport(string name, string url, bool emailRequested)
    {
        public string Name { get; } = name;
        public string Url { get; } = url;
        public bool EmailSent { get; set; }
        public string EmailStatus => !emailRequested ? "not requested" : EmailSent ? "sent" : "failed";
    }
}
