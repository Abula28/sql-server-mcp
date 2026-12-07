using SqlServer.ReadOnly.Core.Models;

namespace SqlServer.ReadOnly.Core.Repositories;

/// <summary>
/// Single read-only metadata access point. Every method maps to exactly one fixed,
/// parameterized, application-defined SQL statement against SQL Server catalog views —
/// there is no code path here that accepts or builds arbitrary SQL text.
/// </summary>
public interface IMetadataRepository
{
    Task<DatabaseInfo> GetDatabaseInfoAsync(SqlEnvironment environment, CancellationToken cancellationToken);

    Task<ConnectionCheckResult> CheckConnectionAsync(SqlEnvironment environment, CancellationToken cancellationToken);

    Task<PagedResult<ProcedureSummary>> ListProceduresAsync(SqlEnvironment environment, string? schemaFilter, PaginationRequest pagination, CancellationToken cancellationToken);

    Task<PagedResult<ProcedureSummary>> SearchProceduresAsync(SqlEnvironment environment, string namePattern, PaginationRequest pagination, CancellationToken cancellationToken);

    Task<IReadOnlyList<DefinitionSearchHit>> SearchProcedureDefinitionsAsync(SqlEnvironment environment, string textPattern, CancellationToken cancellationToken);

    Task<ProcedureDefinition?> GetProcedureAsync(SqlEnvironment environment, string schema, string name, int maxDefinitionLength, CancellationToken cancellationToken);

    Task<PagedResult<FunctionSummary>> ListFunctionsAsync(SqlEnvironment environment, string? schemaFilter, PaginationRequest pagination, CancellationToken cancellationToken);

    Task<FunctionDefinition?> GetFunctionAsync(SqlEnvironment environment, string schema, string name, int maxDefinitionLength, CancellationToken cancellationToken);

    Task<PagedResult<ViewSummary>> ListViewsAsync(SqlEnvironment environment, string? schemaFilter, PaginationRequest pagination, CancellationToken cancellationToken);

    Task<ViewDefinition?> GetViewAsync(SqlEnvironment environment, string schema, string name, int maxDefinitionLength, CancellationToken cancellationToken);

    Task<PagedResult<TableSummary>> ListTablesAsync(SqlEnvironment environment, string? schemaFilter, PaginationRequest pagination, CancellationToken cancellationToken);

    Task<IReadOnlyList<ColumnInfo>?> GetTableSchemaAsync(SqlEnvironment environment, string schema, string name, CancellationToken cancellationToken);

    Task<IReadOnlyList<IndexInfo>?> GetIndexesAsync(SqlEnvironment environment, string schema, string name, CancellationToken cancellationToken);

    Task<IReadOnlyList<ConstraintInfo>?> GetConstraintsAsync(SqlEnvironment environment, string schema, string name, CancellationToken cancellationToken);

    Task<IReadOnlyList<ForeignKeyInfo>?> GetForeignKeysAsync(SqlEnvironment environment, string schema, string name, CancellationToken cancellationToken);

    Task<PagedResult<TriggerSummary>> ListTriggersAsync(SqlEnvironment environment, string? schemaFilter, PaginationRequest pagination, CancellationToken cancellationToken);

    Task<TriggerDefinition?> GetTriggerAsync(SqlEnvironment environment, string schema, string name, int maxDefinitionLength, CancellationToken cancellationToken);

    Task<IReadOnlyList<DependencyInfo>?> GetDependenciesAsync(SqlEnvironment environment, string schema, string name, CancellationToken cancellationToken);

    Task<IReadOnlyList<DependencyInfo>?> GetReferencingObjectsAsync(SqlEnvironment environment, string schema, string name, CancellationToken cancellationToken);
}
