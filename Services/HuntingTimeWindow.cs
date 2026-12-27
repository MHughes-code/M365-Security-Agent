using System.Globalization;

namespace SecurityAgent.Services;

internal sealed record HuntingTimeWindow(DateTimeOffset StartUtc, DateTimeOffset EndUtc,
    DateTimeOffset StartLocal, DateTimeOffset EndLocal, string TimeZoneId, bool Clamped, string Note)
{
    private static readonly string[] LocalFormats =
        ["yyyy-MM-dd'T'HH:mm", "yyyy-MM-dd'T'HH:mm:ss", "yyyy-MM-dd'T'HH:mm:ss.fff"];
    private static readonly string[] OffsetFormats = LocalFormats.Select(format => format + "zzz").ToArray();
    private static readonly string[] UtcFormats = LocalFormats.Select(format => format + "'Z'").ToArray();

    [System.Text.Json.Serialization.JsonIgnore]
    internal bool IsLongTerm { get; init; }

    public string KqlPredicate => IsLongTerm
        ? FormattableString.Invariant($"TimeGenerated >= datetime({StartUtc.UtcDateTime:O}) and TimeGenerated < datetime({EndUtc.UtcDateTime:O})")
        : FormattableString.Invariant($"Timestamp >= datetime({StartUtc.UtcDateTime:O}) and Timestamp < datetime({EndUtc.UtcDateTime:O})");

    public static HuntingTimeWindow Resolve(string? start, string? end, DateTimeOffset now,
        TimeZoneInfo zone, int maxDays = 30, int? defaultStartDays = null)
    {
        var endUtc = string.IsNullOrEmpty(end) ? now : ParseBound(end, true, zone);
        if (endUtc > now)
            endUtc = now;
        var startUtc = start is null && defaultStartDays is int days ? endUtc.AddDays(-days) : ParseBound(start, false, zone);
        var earliest = now.AddDays(-maxDays);
        var clamped = startUtc < earliest;
        if (clamped)
        {
            startUtc = earliest;
            if (startUtc >= endUtc)
                throw new ArgumentException($"The whole window is older than {maxDays} days.");
        }
        if (startUtc >= endUtc)
            throw new ArgumentException("The start must be before the end.");

        var startLocal = TimeZoneInfo.ConvertTime(startUtc, zone);
        var endLocal = TimeZoneInfo.ConvertTime(endUtc, zone);
        var note = FormattableString.Invariant($"{startLocal:yyyy-MM-dd HH:mm:ss zzz} to {endLocal:yyyy-MM-dd HH:mm:ss zzz} ({zone.Id})");
        if (endUtc == now)
            note += " (now)";
        return new(startUtc.ToUniversalTime(), endUtc.ToUniversalTime(), startLocal, endLocal, zone.Id, clamped, note);
    }

    internal static HuntingTimeWindow ResolveLongTerm(string start, string? end, DateTimeOffset now,
        TimeZoneInfo zone, int maxDays)
    {
        var startUtc = WholeSecond(ParseBound(start, false, zone));
        var endUtc = end is null ? now : WholeSecond(ParseBound(end, true, zone));
        endUtc = endUtc > now ? now : endUtc;
        if (startUtc >= endUtc)
            throw new ArgumentException("The start must be before the end.");
        if (endUtc - startUtc > TimeSpan.FromDays(maxDays))
            throw new ArgumentException($"The window must be at most {maxDays} days.");

        return DescribeLongTerm(startUtc, endUtc, zone);
    }

    internal static HuntingTimeWindow DescribeLongTerm(DateTimeOffset startUtc, DateTimeOffset endUtc, TimeZoneInfo zone)
    {
        var startLocal = TimeZoneInfo.ConvertTime(startUtc, zone);
        var endLocal = TimeZoneInfo.ConvertTime(endUtc, zone);
        var note = FormattableString.Invariant($"{startLocal:yyyy-MM-dd HH:mm:ss zzz} to {endLocal:yyyy-MM-dd HH:mm:ss zzz} ({zone.Id})");
        return new(startUtc, endUtc, startLocal, endLocal, zone.Id, false, note) { IsLongTerm = true };
    }

    internal static DateTimeOffset WholeSecond(DateTimeOffset instant)
    {
        var utc = instant.ToUniversalTime();
        return utc.AddTicks(-(utc.Ticks % TimeSpan.TicksPerSecond));
    }

    private static DateTimeOffset ParseBound(string? value, bool end, TimeZoneInfo zone)
    {
        var culture = CultureInfo.InvariantCulture;
        try
        {
            if (DateTime.TryParseExact(value, "yyyy-MM-dd", culture, DateTimeStyles.None, out var date))
                return AsInstant(end ? date.AddDays(1) : date, zone);
            if (value is { Length: >= 22 } && value[^6] is '+' or '-' &&
                DateTimeOffset.TryParseExact(value, OffsetFormats, culture, DateTimeStyles.None, out var offset))
                return offset;
            if (DateTimeOffset.TryParseExact(value, UtcFormats, culture, DateTimeStyles.AssumeUniversal, out var utc))
                return utc;
            if (DateTime.TryParseExact(value, LocalFormats, culture, DateTimeStyles.None, out var local))
                return AsInstant(local, zone);
        }
        catch (ArgumentOutOfRangeException)
        {
            throw new ArgumentException($"Invalid {(end ? "end_date" : "start_date")}: '{value}'.");
        }
        throw new ArgumentException($"Invalid {(end ? "end_date" : "start_date")}: '{value}'.");
    }

    private static DateTimeOffset AsInstant(DateTime local, TimeZoneInfo zone)
    {
        if (zone.IsInvalidTime(local))
        {
            var valid = local;
            do
            {
                valid = valid.AddMinutes(1);
            } while (zone.IsInvalidTime(valid));

            var lower = local.Ticks;
            var upper = valid.Ticks;
            while (upper - lower > 1)
            {
                var middle = lower + (upper - lower) / 2;
                if (zone.IsInvalidTime(new DateTime(middle)))
                    lower = middle;
                else
                    upper = middle;
            }
            local = new DateTime(upper);
        }

        var offset = zone.IsAmbiguousTime(local) ? zone.GetAmbiguousTimeOffsets(local).Min() : zone.GetUtcOffset(local);
        return new DateTimeOffset(local, offset);
    }
}
