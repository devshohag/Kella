using Kella.Infrastructure;

// Kella.Worker hosts the event consumers (rule engine, playbooks, alerts, AI) as a separate process.
// Set Nats:Url to share the durable stream with the API. Local development can run the pipeline in the API.
var builder = Host.CreateApplicationBuilder(args);

if (string.IsNullOrWhiteSpace(builder.Configuration["Nats:Url"]))
    throw new InvalidOperationException("Nats:Url is required for the standalone worker. For in-process development run only Kella.Api.");

builder.Services.AddKellaInfrastructure(builder.Configuration);
builder.Services.AddKellaPipeline();
builder.Services.AddSingleton<Kella.Infrastructure.Ai.AiKeyCipher>();
builder.Services.AddSingleton<Kella.Infrastructure.Ai.IAiProviderFactory, Kella.Infrastructure.Ai.AiProviderFactory>();
builder.Services.AddHostedService<Kella.Infrastructure.Ai.IncidentAnalysisWorker>();
builder.Services.AddScoped<Kella.Infrastructure.Reports.OperationalReports>();
builder.Services.AddHostedService<Kella.Infrastructure.Reports.ReportSummaryWorker>();

var host = builder.Build();
host.Run();
