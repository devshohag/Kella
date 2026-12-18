-- Run as the migration owner after applying migrations.
-- Create the kella_runtime role and grant it to a dedicated login before running this script.
BEGIN;
GRANT USAGE ON SCHEMA public TO kella_runtime;
GRANT EXECUTE ON FUNCTION public.kella_login_org(text), public.kella_telegram_org(text),
    public.kella_agent_org(text), public.kella_enrollment_org(text),
    public.kella_heartbeat_org(text), public.kella_status_org(text) TO kella_runtime;
GRANT SELECT ON organizations TO kella_runtime;
GRANT UPDATE ("Settings") ON organizations TO kella_runtime;
GRANT SELECT, INSERT, UPDATE ON users TO kella_runtime;
GRANT SELECT ON rules TO kella_runtime;
GRANT SELECT, INSERT, UPDATE ON servers, enrollment_keys, telegram_updates TO kella_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON auth_sessions, assets, workspaces, tenants,
    events, findings, incidents, actions, agent_commands, baselines, ip_reputation,
    alert_routes, alert_deliveries TO kella_runtime;
GRANT SELECT, INSERT ON audit_log, notification_replies TO kella_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON incident_analysis_jobs, report_summary_deliveries TO kella_runtime;
GRANT SELECT, INSERT, UPDATE ON event_receipts TO kella_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON mailbox_countries TO kella_runtime;
GRANT SELECT, INSERT, UPDATE ON ip_reputation_checks TO kella_runtime;
GRANT USAGE ON SCHEMA graph TO kella_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON graph.graph_nodes, graph.graph_edges, graph.graph_state, graph.graph_rollups TO kella_runtime;
COMMIT;
GRANT SELECT, INSERT, UPDATE, DELETE ON plan_limits TO kella_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON monitors, monitor_checks, status_pages TO kella_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON appsumo_licenses, appsumo_events, org_alert_channels TO kella_runtime;
