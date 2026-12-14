using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SqlServer.Mcp.Core.ChangeManagement;
using SqlServer.Mcp.Core.Diagnostics;
using SqlServer.Mcp.Core.Repositories;
using SqlServer.Mcp.Core.Security;
using SqlServer.Mcp.Infrastructure.ChangeManagement;
using SqlServer.Mcp.Infrastructure.Concurrency;
using SqlServer.Mcp.Infrastructure.Configuration;
using SqlServer.Mcp.Infrastructure.Connections;
using SqlServer.Mcp.Infrastructure.Credentials;
using SqlServer.Mcp.Infrastructure.Diagnostics;
using SqlServer.Mcp.Infrastructure.Repositories;
using SqlServer.Mcp.Infrastructure.Security;
using SqlServer.Mcp.Tools;

// Claude Code launches this process with ITS OWN working directory (typically the consuming
// project's root), not this server's install folder. Host.CreateApplicationBuilder defaults
// the content root — and therefore where appsettings.json is resolved from — to the current
// working directory, not the executable's directory. Pinning it to AppContext.BaseDirectory
// means configuration is always found next to the exe, regardless of the caller's cwd.
var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
{
    Args = args,
    ContentRootPath = AppContext.BaseDirectory,
});

// MCP over stdio requires stdout to carry ONLY protocol frames. All diagnostic logging must
// go to stderr, and verbosity is kept low so nothing operationally sensitive is ever written.
builder.Logging.ClearProviders();
builder.Logging.AddConsole(options =>
{
    options.LogToStandardErrorThreshold = LogLevel.Trace;
});
builder.Logging.SetMinimumLevel(LogLevel.Information);

// Optional, git-ignored, developer-local override layered on top of the checked-in
// appsettings.json (e.g. pointing Dev at a personal SQL instance without touching tracked
// config). Never required — the server runs fine without it — and never a place for secrets;
// credentials still only ever come from Windows Integrated Auth or Windows Credential
// Manager. See README.md "Local configuration overrides".
builder.Configuration.AddJsonFile("appsettings.Local.json", optional: true, reloadOnChange: false);

builder.Services.Configure<ServerRootOptions>(builder.Configuration.GetSection(ServerRootOptions.SectionName));

builder.Services.AddSingleton<WindowsCredentialStore>();
builder.Services.AddSingleton<ICredentialProvider, WindowsCredentialProvider>();
builder.Services.AddSingleton<IEnvironmentRegistry, EnvironmentRegistry>();
builder.Services.AddSingleton<ISqlConnectionFactory, SqlConnectionFactory>();
builder.Services.AddSingleton<IErrorSanitizer, ErrorSanitizer>();
builder.Services.AddSingleton<ISecretRedactor, SecretRedactor>();
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<IPermissionValidator, PermissionValidator>();
builder.Services.AddSingleton<IPermissionGate, PermissionGate>();
builder.Services.AddSingleton<IMetadataRepository, SqlMetadataRepository>();
builder.Services.AddSingleton<IProcedureComparer, ProcedureComparer>();
builder.Services.AddSingleton<IConnectionDiagnosticsService, ConnectionDiagnosticsService>();
builder.Services.AddSingleton<RequestThrottle>();

// Change-management: this host registers ONLY the preparation-side interface. The
// concrete FileChangeProposalStore also implements IChangeApprovalRecorder, but that
// interface is deliberately never registered here — only the separate, human-operated
// SqlServer.Mcp.Approval utility (a different process, different Program.cs) resolves it.
// This is what makes it structurally impossible for any MCP tool call to record an
// approval/rejection/handoff decision, not merely a convention. See
// ChangeManagementToolInventoryTests for the regression test that locks this in.
builder.Services.AddSingleton<FileChangeProposalStore>();
builder.Services.AddSingleton<IChangeProposalAuthoring>(sp => sp.GetRequiredService<FileChangeProposalStore>());

// Same pattern, same reasoning, for execution: this host registers ONLY the read-only result
// interface. IExecutionLifecycleRecorder (claim/start/complete/resolve an execution) is
// deliberately never registered here — only the separate, human-operated execution utility
// resolves it. The MCP server process therefore has no code path, no tool, and no
// configuration flag that can claim a proposal or run SQL against it. See
// NoToolTypeClass_DependsOnTheExecutionLifecycleRecorder for the regression test.
builder.Services.AddSingleton<IExecutionResultReader>(sp => sp.GetRequiredService<FileChangeProposalStore>());

builder.Services
    .AddMcpServer(options =>
    {
        options.ServerInfo = new ModelContextProtocol.Protocol.Implementation
        {
            Name = "sqlserver-mcp",
            Version = "1.0.0",
        };
    })
    .WithStdioServerTransport()
    .WithTools<EnvironmentTools>()
    .WithTools<ProcedureTools>()
    .WithTools<FunctionTools>()
    .WithTools<ViewTools>()
    .WithTools<TableTools>()
    .WithTools<TriggerTools>()
    .WithTools<DependencyTools>()
    .WithTools<ComparisonTools>()
    .WithTools<ChangeProposalTools>()
    .WithTools<ExecutionResultTools>();

var app = builder.Build();
await app.RunAsync();
