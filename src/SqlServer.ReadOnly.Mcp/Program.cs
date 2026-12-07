using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SqlServer.ReadOnly.Core.Diagnostics;
using SqlServer.ReadOnly.Core.Repositories;
using SqlServer.ReadOnly.Core.Security;
using SqlServer.ReadOnly.Infrastructure.Concurrency;
using SqlServer.ReadOnly.Infrastructure.Configuration;
using SqlServer.ReadOnly.Infrastructure.Connections;
using SqlServer.ReadOnly.Infrastructure.Credentials;
using SqlServer.ReadOnly.Infrastructure.Diagnostics;
using SqlServer.ReadOnly.Infrastructure.Repositories;
using SqlServer.ReadOnly.Infrastructure.Security;
using SqlServer.ReadOnly.Mcp.Tools;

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

builder.Services
    .AddMcpServer(options =>
    {
        options.ServerInfo = new ModelContextProtocol.Protocol.Implementation
        {
            Name = "sqlserver-readonly-mcp",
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
    .WithTools<ComparisonTools>();

var app = builder.Build();
await app.RunAsync();
