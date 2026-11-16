using System.Globalization;
using System.Net;
using System.Text;
using Kella.Infrastructure.Reports;

namespace Kella.Api.Endpoints;

public static class ReportExport
{
    public sealed record FileContent(byte[] Content, string ContentType);

    public static bool Supports(string format) => format is "csv" or "html" or "pdf";

    public static FileContent Render(OperationalReport report, string format)
    {
        var rows = Rows(report).ToArray();
        return format switch
        {
            "csv" => new(Encoding.UTF8.GetBytes(string.Join("\r\n", rows.Select(row => string.Join(',', row.Select(Csv)))) + "\r\n"),
                "text/csv; charset=utf-8"),
            "html" => new(Encoding.UTF8.GetBytes(Html(report, rows)), "text/html; charset=utf-8"),
            "pdf" => new(Pdf(report, rows), "application/pdf"),
            _ => throw new ArgumentOutOfRangeException(nameof(format)),
        };
    }

    private static IEnumerable<string[]> Rows(OperationalReport report)
    {
        yield return ["Category", "Reference", "Type", "Status", "UTC time", "Acknowledge seconds", "Contain seconds"];
        foreach (var row in report.Incidents)
            yield return ["Incident", $"INC-{row.Number} ({row.Id:D})", row.Type, row.Status, Date(row.OpenedAt),
                row.AcknowledgementSeconds?.ToString("F0", CultureInfo.InvariantCulture) ?? "",
                row.ContainmentSeconds?.ToString("F0", CultureInfo.InvariantCulture) ?? ""];
        foreach (var row in report.Findings)
            yield return ["Finding", row.Id.ToString("D"), row.Rule, row.Severity, Date(row.At), "", ""];
        foreach (var row in report.Actions)
            yield return ["Action", row.Id.ToString("D"), row.Kind, row.Outcome, Date(row.ExecutedAt), "", ""];
        foreach (var row in report.Health)
            yield return ["Health", row.ServerId.ToString("D"), row.EventType, row.Severity, Date(row.At), "", ""];
    }

    private static string Date(DateTimeOffset? value) => value?.ToUniversalTime().ToString("u", CultureInfo.InvariantCulture) ?? "";

    private static string Csv(string value)
    {
        if (value.TrimStart() is { Length: > 0 } trimmed && trimmed[0] is '=' or '-' or '+' or '@')
            value = "'" + value;
        return "\"" + value.Replace("\"", "\"\"") + "\"";
    }

    private static string Html(OperationalReport report, IReadOnlyList<string[]> rows)
    {
        var html = new StringBuilder("""
            <!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
            <title>Kella operational report</title><style>
            body{font:15px system-ui;color:#162239;max-width:80rem;margin:2rem auto;padding:0 1rem}
            table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:.4rem;border-bottom:1px solid #dde2ed;overflow-wrap:anywhere}
            th{background:#edf2fa}caption{text-align:left;margin-bottom:.6rem}
            </style><main><h1>Kella operational report</h1>
            """);
        html.Append("<p>").Append(WebUtility.HtmlEncode(Date(report.Range.From))).Append(" to ")
            .Append(WebUtility.HtmlEncode(Date(report.Range.To))).Append(" (UTC)</p>");
        if (report.Truncated) html.Append("<p>Result limit reached. Select a shorter date range for more rows.</p>");
        html.Append("<table><caption>Observed records</caption><thead>");
        for (var i = 0; i < rows.Count; i++)
        {
            if (i == 1) html.Append("</thead><tbody>");
            var tag = i == 0 ? "th" : "td";
            html.Append("<tr>");
            foreach (var value in rows[i])
                html.Append('<').Append(tag).Append('>').Append(WebUtility.HtmlEncode(value)).Append("</").Append(tag).Append('>');
            html.Append("</tr>");
        }
        return html.Append(rows.Count == 1 ? "</thead>" : "</tbody>").Append("</table></main></html>").ToString();
    }

    private static byte[] Pdf(OperationalReport report, IReadOnlyList<string[]> rows)
    {
        var lines = new List<string> { "Kella operational report", $"{Date(report.Range.From)} to {Date(report.Range.To)} (UTC)" };
        if (report.Truncated) lines.Add("Result limit reached.");
        foreach (var row in rows.Skip(1))
        {
            lines.Add($"{row[0]}   {row[1]}   {row[3]}");
            lines.Add($"  {row[2]}   {row[4]}" + (row[5].Length + row[6].Length == 0 ? "" : $"   Ack {row[5]}s / containment {row[6]}s"));
        }
        var pages = lines.Chunk(50).ToArray();
        var objects = new List<string>
        {
            "<< /Type /Catalog /Pages 2 0 R >>",
            $"<< /Type /Pages /Count {pages.Length} /Kids [{string.Join(' ', Enumerable.Range(0, pages.Length).Select(i => $"{4 + 2 * i} 0 R"))}] >>",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>",
        };
        for (var i = 0; i < pages.Length; i++)
        {
            objects.Add($"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {5 + 2 * i} 0 R >>");
            var page = new StringBuilder("BT /F1 8 Tf 36 750 Td 13 TL\n");
            foreach (var line in pages[i]) page.Append('(').Append(PdfText(line)).Append(") Tj T*\n");
            page.Append("ET\n");
            objects.Add($"<< /Length {page.Length} >>\nstream\n{page}endstream");
        }
        var document = new StringBuilder("%PDF-1.4\n");
        var offsets = new List<int>();
        for (var i = 0; i < objects.Count; i++)
        {
            offsets.Add(document.Length);
            document.Append(i + 1).Append(" 0 obj\n").Append(objects[i]).Append("\nendobj\n");
        }
        var xref = document.Length;
        document.Append("xref\n0 ").Append(objects.Count + 1).Append("\n0000000000 65535 f \n");
        foreach (var offset in offsets) document.Append(offset.ToString("D10", CultureInfo.InvariantCulture)).Append(" 00000 n \n");
        document.Append("trailer\n<< /Size ").Append(objects.Count + 1).Append(" /Root 1 0 R >>\nstartxref\n").Append(xref).Append("\n%%EOF\n");
        return Encoding.ASCII.GetBytes(document.ToString());
    }

    private static string PdfText(string line) => new string(line.Take(110).Select(ch => ch is >= ' ' and <= '~' ? ch : '?').ToArray())
        .Replace("\\", "\\\\").Replace("(", "\\(").Replace(")", "\\)");
}
