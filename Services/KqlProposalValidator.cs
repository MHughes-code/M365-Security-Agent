using Kusto.Language;
using Kusto.Language.Symbols;
using Kusto.Language.Syntax;
using Microsoft.Extensions.Logging;
using System.Text.Json;

namespace SecurityAgent.Services;

internal sealed class KqlProposalValidator(AdvancedHuntingService hunting, ILogger logger)
{
    private const int MaxSchemaLookups = 5;
    private static readonly GlobalState EmptyDatabase = WithTables([]);

    public async Task<QueryDiagnostic[]> ValidateAsync(string query, CancellationToken cancellationToken)
    {
        var syntaxErrors = SyntaxErrors(query);
        if (syntaxErrors.Length != 0)
            return syntaxErrors;

        var code = KustoCode.ParseAndAnalyze(query, EmptyDatabase);
        var diagnostics = code.GetDiagnostics();
        var declarations = code.Syntax.GetDescendants<LetStatement>();
        var locals = declarations.Select(statement => statement.Name.SimpleName).ToHashSet(StringComparer.Ordinal);
        var aliasLocations = TabularAliasLocations(code.Syntax, declarations);
        var candidates = diagnostics.Where(diagnostic => diagnostic.Code == "KS204" ||
                (diagnostic.Code == "KS142" && aliasLocations.Contains(diagnostic.Start)))
            .Select(diagnostic =>
            {
                var raw = query.Substring(diagnostic.Start, diagnostic.Length);
                var name = raw.StartsWith("['", StringComparison.Ordinal) || raw.StartsWith("[\"", StringComparison.Ordinal)
                    ? raw[2..^2] : raw;
                return (Name: name, Diagnostic: diagnostic);
            })
            .Where(candidate => !locals.Contains(candidate.Name))
            .DistinctBy(candidate => candidate.Name, StringComparer.Ordinal)
            .ToArray();
        var syntaxOnly = HasUnresolvedFunction(diagnostics) || candidates.Length > MaxSchemaLookups;
        var tables = new List<TableSymbol>();
        var unknown = new List<QueryDiagnostic>();
        foreach (var candidate in candidates.Take(MaxSchemaLookups))
        {
            var schema = await hunting.GetTableSchemaAsync(candidate.Name, cancellationToken);
            if (schema.Unresolved)
            {
                unknown.Add(Describe(query, candidate.Diagnostic, $"Unknown table '{candidate.Name}'."));
                continue;
            }
            if (schema.Status != "ok" || schema.Rows is not { Length: > 0 })
            {
                syntaxOnly = true;
                continue;
            }
            var columns = new List<ColumnSymbol>();
            foreach (var row in schema.Rows)
            {
                if (!row.TryGetValue("ColumnName", out var name) ||
                    name.ValueKind != JsonValueKind.String || string.IsNullOrEmpty(name.GetString()) ||
                    !row.TryGetValue("ColumnType", out var type) || type.ValueKind != JsonValueKind.String)
                {
                    syntaxOnly = true;
                    break;
                }
                columns.Add(new ColumnSymbol(name.GetString()!, ScalarTypes.GetSymbol(type.GetString()!) ?? ScalarTypes.Unknown));
            }
            tables.Add(new TableSymbol(candidate.Name, columns));
        }

        if (unknown.Count != 0)
            return unknown.ToArray();
        if (!syntaxOnly)
        {
            diagnostics = KustoCode.ParseAndAnalyze(query, WithTables(tables)).GetDiagnostics();
            if (!HasUnresolvedFunction(diagnostics))
            {
                return diagnostics.Where(diagnostic => diagnostic.Severity == DiagnosticSeverity.Error &&
                        diagnostic.Code is "KS142" or "KS204" or "KS145")
                    .Select(diagnostic => Describe(query, diagnostic)).ToArray();
            }
        }
        logger.LogInformation("Hunting proposal validation checked syntax only");
        return [];
    }

    private static HashSet<int> TabularAliasLocations(SyntaxNode syntax, IEnumerable<LetStatement> declarations)
    {
        static NameReference? Reference(Expression expression)
        {
            while (expression is ParenthesizedExpression parenthesized)
                expression = parenthesized.Expression;
            return expression as NameReference;
        }

        var tabularInputs = syntax.GetDescendants<PipeExpression>().Select(pipe => pipe.Expression)
            .Concat(syntax.GetDescendants<ExpressionStatement>().Select(statement => statement.Expression))
            .Concat(syntax.GetDescendants<JoinOperator>().Select(join => join.Expression))
            .Concat(syntax.GetDescendants<UnionOperator>().SelectMany(union => union.Expressions.Select(item => item.Element)));
        var names = tabularInputs.Select(Reference).OfType<NameReference>()
            .Select(reference => reference.SimpleName).ToHashSet(StringComparer.Ordinal);
        var locations = new HashSet<int>();
        // Kusto reports a bare let alias as KS142 until its inferred table is bound.
        foreach (var declaration in declarations.Reverse())
        {
            if (names.Contains(declaration.Name.SimpleName) && Reference(declaration.Expression) is { } target)
            {
                names.Add(target.SimpleName);
                locations.Add(target.TextStart);
            }
        }
        return locations;
    }

    internal static QueryDiagnostic[] SyntaxErrors(string query) =>
        KustoCode.Parse(query).GetSyntaxDiagnostics()
            .Where(diagnostic => diagnostic.Severity == DiagnosticSeverity.Error)
            .Select(diagnostic => Describe(query, diagnostic)).ToArray();

    private static bool HasUnresolvedFunction(IEnumerable<Diagnostic> diagnostics) =>
        diagnostics.Any(diagnostic => diagnostic.Code is "KS211" or "KS143");

    private static GlobalState WithTables(IEnumerable<TableSymbol> tables) =>
        GlobalState.Default.WithDatabase(new DatabaseSymbol("Hunting", tables));

    private static QueryDiagnostic Describe(string query, Diagnostic diagnostic, string? message = null)
    {
        var line = 1;
        var column = 1;
        for (var i = 0; i < diagnostic.Start && i < query.Length; i++)
        {
            if (query[i] == '\r' || (query[i] == '\n' && (i == 0 || query[i - 1] != '\r')))
            {
                line++;
                column = 1;
            }
            else if (query[i] != '\n')
                column++;
        }
        return new(message ?? diagnostic.Message, line, column);
    }

    internal sealed record QueryDiagnostic(string message, int line, int column);
}
