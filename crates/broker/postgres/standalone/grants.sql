GRANT USAGE ON SCHEMA warden TO run_warden;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA warden TO run_warden;
REVOKE UPDATE, DELETE, TRUNCATE, TRIGGER ON warden.audit_entries FROM run_warden;
REVOKE DELETE ON warden.trusted_apps, warden.trusted_app_roles, warden.tailscale_children, warden.approver_devices, warden.launch_passes, warden.launch_asks FROM run_warden;
REVOKE DELETE ON warden.proxy_operations FROM run_warden;
REVOKE UPDATE, DELETE ON warden.proxy_closed FROM run_warden;
REVOKE INSERT, UPDATE, DELETE ON warden.proxy_launcher_policy FROM run_warden;
REVOKE DELETE, UPDATE ON warden.proxy_launches FROM run_warden;
GRANT UPDATE (end_before, confirmed_before, is_open) ON warden.proxy_launches TO run_warden;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA warden TO run_warden;
REVOKE USAGE ON SEQUENCE warden.proxy_launcher_policy_revision_seq FROM run_warden;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA warden TO run_warden;
REVOKE INSERT, UPDATE, DELETE ON warden.broker_identity FROM run_warden;
GRANT USAGE ON SCHEMA warden_catalog TO run_warden;
GRANT SELECT ON warden_catalog.entries, warden_catalog.bindings TO run_warden;
-- standalone
GRANT USAGE ON SCHEMA warden_standalone TO run_warden;
GRANT SELECT ON ALL TABLES IN SCHEMA warden_standalone TO run_warden;
GRANT INSERT ON warden_standalone.service_keys TO run_warden;
