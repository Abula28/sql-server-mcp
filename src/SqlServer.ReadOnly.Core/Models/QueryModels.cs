namespace SqlServer.ReadOnly.Core.Models;

public sealed record SchemaObjectRef(string Schema, string Name);

public sealed record PaginationRequest(int Skip, int Take)
{
    public const int MaxTake = 200;
    public const int DefaultTake = 50;

    public static PaginationRequest Create(int? skip, int? take)
    {
        var s = skip.GetValueOrDefault(0);
        var t = take.GetValueOrDefault(DefaultTake);
        if (s < 0) s = 0;
        if (t <= 0) t = DefaultTake;
        if (t > MaxTake) t = MaxTake;
        return new PaginationRequest(s, t);
    }
}

public sealed record PagedResult<T>(IReadOnlyList<T> Items, int Skip, int Take, bool HasMore, int ReturnedCount);

public sealed record ProcedureSummary(string Schema, string Name, DateTime CreatedUtc, DateTime ModifiedUtc);

public sealed record ParameterInfo(
    string Name,
    string DataType,
    int? MaxLength,
    byte? Precision,
    byte? Scale,
    bool IsOutput,
    bool HasDefault,
    int Ordinal);

public sealed record ProcedureDefinition(
    string Schema,
    string Name,
    DateTime CreatedUtc,
    DateTime ModifiedUtc,
    IReadOnlyList<ParameterInfo> Parameters,
    string? Definition,
    string DefinitionHash,
    bool IsEncrypted,
    bool Truncated);

public sealed record FunctionSummary(string Schema, string Name, string FunctionType, DateTime CreatedUtc, DateTime ModifiedUtc);

public sealed record FunctionDefinition(
    string Schema,
    string Name,
    string FunctionType,
    DateTime CreatedUtc,
    DateTime ModifiedUtc,
    IReadOnlyList<ParameterInfo> Parameters,
    string? Definition,
    string DefinitionHash,
    bool IsEncrypted,
    bool Truncated);

public sealed record ViewSummary(string Schema, string Name, DateTime CreatedUtc, DateTime ModifiedUtc);

public sealed record ViewDefinition(
    string Schema,
    string Name,
    DateTime CreatedUtc,
    DateTime ModifiedUtc,
    string? Definition,
    string DefinitionHash,
    bool IsEncrypted,
    bool Truncated);

public sealed record TableSummary(string Schema, string Name, DateTime CreatedUtc, DateTime ModifiedUtc);

public sealed record ColumnInfo(
    string Name,
    int Ordinal,
    string DataType,
    int? MaxLength,
    byte? Precision,
    byte? Scale,
    bool IsNullable,
    bool IsIdentity,
    long? IdentitySeed,
    long? IdentityIncrement,
    string? DefaultDefinition,
    bool IsComputed,
    string? ComputedDefinition);

public sealed record IndexInfo(
    string Name,
    string IndexType,
    bool IsUnique,
    bool IsPrimaryKey,
    IReadOnlyList<string> KeyColumns,
    IReadOnlyList<string> IncludedColumns);

public sealed record ConstraintInfo(
    string Name,
    string ConstraintType,
    IReadOnlyList<string> Columns,
    string? Definition);

public sealed record ForeignKeyInfo(
    string Name,
    string Schema,
    string Table,
    IReadOnlyList<string> Columns,
    string ReferencedSchema,
    string ReferencedTable,
    IReadOnlyList<string> ReferencedColumns);

public sealed record TriggerSummary(string Schema, string TableName, string TriggerName, DateTime CreatedUtc, DateTime ModifiedUtc, bool IsDisabled);

public sealed record TriggerDefinition(
    string Schema,
    string TableName,
    string TriggerName,
    DateTime CreatedUtc,
    DateTime ModifiedUtc,
    bool IsDisabled,
    string? Definition,
    string DefinitionHash,
    bool IsEncrypted,
    bool Truncated);

public sealed record DependencyInfo(
    string? ReferencedSchema,
    string? ReferencedName,
    string? ReferencedType,
    bool IsAmbiguous);

public sealed record DatabaseInfo(
    string DatabaseName,
    string ServerVersion,
    string Edition,
    int CompatibilityLevel,
    string Collation);

public sealed record DefinitionSearchHit(
    string Schema,
    string Name,
    string ObjectType,
    string Snippet);

public sealed record ConnectionCheckResult(
    bool Connected,
    bool EncryptionEnabled,
    bool CertificateValidated,
    bool PermissionsValidated,
    IReadOnlyList<string> Warnings);

public sealed record ProcedureComparisonResult(
    string Schema,
    string Name,
    bool ExistsInDev,
    bool ExistsInPreprod,
    string? DevHash,
    string? PreprodHash,
    DateTime? DevModifiedUtc,
    DateTime? PreprodModifiedUtc,
    bool Differs,
    IReadOnlyList<string> BoundedDiffLines);
