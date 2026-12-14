using System.Reflection;
using ModelContextProtocol.Server;
using SqlServer.Mcp.Core.ChangeManagement;
using SqlServer.Mcp.Core.Security;
using SqlServer.Mcp.Tools;
using Xunit;

namespace SqlServer.Mcp.Tests;

/// <summary>
/// Verifies, by reflecting over every [McpServerToolType] class in the Mcp assembly, that the
/// expected read-only tools exist and — critically — that no tool exists anywhere that could
/// execute arbitrary SQL, call EXEC/EXECUTE, run OS commands, or otherwise escape the
/// predefined metadata-query surface.
/// </summary>
public class ToolInventoryTests
{
    private static readonly string[] ExpectedToolNames =
    [
        "list_environments", "check_connection", "get_database_info",
        "list_procedures", "search_procedures", "search_procedure_definitions", "get_procedure",
        "list_functions", "get_function",
        "list_views", "get_view",
        "list_tables", "get_table_schema", "get_indexes", "get_constraints", "get_foreign_keys",
        "list_triggers", "get_trigger",
        "get_dependencies", "get_referencing_objects",
        "compare_procedures",
        "create_change_proposal", "get_change_proposal", "list_change_proposals",
        "submit_change_proposal_for_review", "complete_change_proposal_review",
        "cancel_change_proposal", "get_change_proposal_audit_log",
        "get_execution_result",
    ];

    private static readonly string[] ForbiddenNameFragments =
    [
        "execute_sql", "exec_sql", "run_sql", "run_query", "execute_query", "raw_sql",
        "sp_executesql", "xp_cmdshell", "shell", "os_command", "insert", "update", "delete",
        "drop", "truncate", "merge", "grant", "revoke", "deny",
        // Change-management additions: no MCP tool may ever approve, reject, deploy/hand off,
        // or execute a proposal — only the separate, human-operated SqlServer.Mcp.Approval
        // utility (which has no MCP tool surface at all) may do any of those. "change_proposal"
        // itself is intentionally allowed (that's the capability-gated preparation surface);
        // these fragments guard the specific verbs that must never appear on an MCP-reachable
        // tool name.
        "approve", "reject", "deploy", "handoff", "hand_off", "execute", "claim",
    ];

    private static IEnumerable<(string Name, MethodInfo Method)> DiscoverTools()
    {
        var assembly = typeof(EnvironmentTools).Assembly;
        foreach (var type in assembly.GetTypes())
        {
            if (type.GetCustomAttribute<McpServerToolTypeAttribute>() is null)
            {
                continue;
            }

            foreach (var method in type.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static))
            {
                var attribute = method.GetCustomAttribute<McpServerToolAttribute>();
                if (attribute is null)
                {
                    continue;
                }

                yield return (attribute.Name ?? method.Name, method);
            }
        }
    }

    [Fact]
    public void AllExpectedToolsAreRegistered()
    {
        var discovered = DiscoverTools().Select(t => t.Name).ToHashSet();

        foreach (var expected in ExpectedToolNames)
        {
            Assert.Contains(expected, discovered);
        }
    }

    [Fact]
    public void ExactlyTheExpectedToolSetExists_NoExtras()
    {
        var discovered = DiscoverTools().Select(t => t.Name).OrderBy(x => x).ToList();
        var expected = ExpectedToolNames.OrderBy(x => x).ToList();

        Assert.Equal(expected, discovered);
    }

    [Fact]
    public void NoToolNameResemblesArbitraryExecutionOrMutation()
    {
        foreach (var (name, _) in DiscoverTools())
        {
            foreach (var forbidden in ForbiddenNameFragments)
            {
                Assert.DoesNotContain(forbidden, name, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    [Fact]
    public void EveryDatabaseToolAcceptsAnExplicitEnvironmentParameter()
    {
        // compare_procedures is the sole, documented exception: it always operates on both
        // Dev and Preprod by design, so there is no single environment to select.
        var exempt = new HashSet<string> { "list_environments", "compare_procedures" };

        foreach (var (name, method) in DiscoverTools())
        {
            if (exempt.Contains(name))
            {
                continue;
            }

            Assert.Contains(method.GetParameters(), p => p.Name == "environment" && p.ParameterType == typeof(string));
        }
    }

    /// <summary>
    /// Regression test for the audit's Critical finding (permission validation was not
    /// enforced on every metadata tool). Locks in the fix at the class-wiring level: every
    /// [McpServerToolType] class must take an IPermissionGate dependency, so a future tool
    /// class added without one fails this test immediately rather than silently bypassing
    /// permission checks the way every tool except check_connection used to.
    /// </summary>
    [Fact]
    public void EveryToolTypeClass_DependsOnThePermissionGate()
    {
        var assembly = typeof(EnvironmentTools).Assembly;
        var toolTypeClasses = assembly.GetTypes().Where(t => t.GetCustomAttribute<McpServerToolTypeAttribute>() is not null);

        foreach (var type in toolTypeClasses)
        {
            var constructorParameterTypes = type.GetConstructors().SelectMany(c => c.GetParameters()).Select(p => p.ParameterType);
            Assert.Contains(typeof(IPermissionGate), constructorParameterTypes);
        }
    }

    /// <summary>
    /// Structural enforcement — not just convention — that no MCP tool can record an
    /// approval/rejection/handoff decision for a change proposal. <see cref="IChangeApprovalRecorder"/>
    /// is the only interface that can do that, and it must never be a dependency of any
    /// [McpServerToolType] class; the separate SqlServer.Mcp.Approval utility is the sole
    /// consumer. If this test ever fails, a tool was wired to the approval-recording interface
    /// and must be fixed before merging, not have this test loosened.
    /// </summary>
    [Fact]
    public void NoToolTypeClass_DependsOnTheApprovalRecorder()
    {
        var assembly = typeof(EnvironmentTools).Assembly;
        var toolTypeClasses = assembly.GetTypes().Where(t => t.GetCustomAttribute<McpServerToolTypeAttribute>() is not null);

        foreach (var type in toolTypeClasses)
        {
            var constructorParameterTypes = type.GetConstructors().SelectMany(c => c.GetParameters()).Select(p => p.ParameterType);
            Assert.DoesNotContain(typeof(IChangeApprovalRecorder), constructorParameterTypes);
        }
    }

    /// <summary>
    /// Same structural guarantee as <see cref="NoToolTypeClass_DependsOnTheApprovalRecorder"/>,
    /// for execution: <see cref="IExecutionLifecycleRecorder"/> (claim/start/complete/resolve an
    /// execution) must never be a dependency of any MCP tool class. The only interface a tool
    /// may depend on for execution-related data is the read-only
    /// <see cref="IExecutionResultReader"/> — see <see cref="ExecutionResultTools"/>. The
    /// separate, human-operated execution utility is the sole consumer of
    /// <see cref="IExecutionLifecycleRecorder"/>; if this test ever fails, a tool was wired to
    /// the execution-claiming interface and must be fixed before merging, not have this test
    /// loosened.
    /// </summary>
    [Fact]
    public void NoToolTypeClass_DependsOnTheExecutionLifecycleRecorder()
    {
        var assembly = typeof(EnvironmentTools).Assembly;
        var toolTypeClasses = assembly.GetTypes().Where(t => t.GetCustomAttribute<McpServerToolTypeAttribute>() is not null);

        foreach (var type in toolTypeClasses)
        {
            var constructorParameterTypes = type.GetConstructors().SelectMany(c => c.GetParameters()).Select(p => p.ParameterType);
            Assert.DoesNotContain(typeof(IExecutionLifecycleRecorder), constructorParameterTypes);
        }
    }
}
