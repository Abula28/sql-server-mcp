/* ============================================================================================
   SqlServer.ReadOnly.Mcp — Least-Privilege Database Principal Setup Template
   ============================================================================================

   STATUS: TEMPLATE ONLY. NOT EXECUTED BY THIS TOOL, BY CLAUDE CODE, OR BY ANY AGENT.

   This script must be reviewed and run MANUALLY by a DBA against ONE target database at a
   time (Dev or Preprod — never Production). Replace the placeholder names before running.
   Nothing in this repository executes this script automatically; it is provided purely as a
   documented, reviewable starting point.

   Effective permissions model
   ----------------------------
   The principal created here receives:
     - VIEW DEFINITION at the database scope: lets it read object text via sys.sql_modules,
       sys.parameters, etc. — exactly what list_*/get_* tools need. It does NOT grant SELECT
       on any business table's rows.
     - VIEW DATABASE STATE: lets it query certain dynamic management/catalog views used for
       permission self-checks (e.g. role membership). It does NOT grant data access.
     - Default (public) visibility into catalog views (sys.objects, sys.schemas, sys.tables,
       sys.columns, sys.indexes, sys.foreign_keys, sys.triggers, sys.sql_expression_dependencies,
       etc.) — these are metadata-only, visible to any principal with CONNECT and VIEW
       DEFINITION on the securables they describe, and never return row data themselves.

   Explicitly NOT granted (verify this with the verification queries below after setup):
     - db_owner, db_datawriter, db_ddladmin, db_securityadmin, sysadmin
     - CONTROL on the database or any schema
     - ALTER ANY USER / ALTER ANY ROLE / TAKE OWNERSHIP
     - INSERT / UPDATE / DELETE / unrestricted EXECUTE at the database scope
     - SELECT on business tables (the server's own PermissionValidator additionally checks
       for dangerous permissions at connection time and fails closed if any are found)
   ============================================================================================ */

:setvar TargetDatabase "REPLACE_WITH_DATABASE_NAME"
:setvar LoginName "REPLACE_WITH_LOGIN_NAME"          -- e.g. svc_mcp_readonly_dev
:setvar UseWindowsAuth "true"                        -- "true" = Windows/AD login, "false" = SQL login
:setvar SqlLoginPassword "REPLACE_BEFORE_RUNNING"    -- only used when UseWindowsAuth = false; DBA sets a strong password out-of-band

USE master;
GO

/* ---- 1. Create the server login (choose ONE of the two blocks below) -------------------- */

-- 1a. Windows/AD login (preferred — enables Windows Integrated Authentication, so the MCP
--     server never needs to store a password at all).
-- IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'$(LoginName)')
-- BEGIN
--     CREATE LOGIN [$(LoginName)] FROM WINDOWS;
-- END
-- GO

-- 1b. SQL Server login (only if Windows auth is not available in this environment). The DBA
--     sets the real password directly on the server console or via a secure channel — never
--     paste it into this file or any ticket/chat.
-- IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'$(LoginName)')
-- BEGIN
--     CREATE LOGIN [$(LoginName)] WITH PASSWORD = N'$(SqlLoginPassword)', CHECK_POLICY = ON;
-- END
-- GO

/* ---- 2. Create the database user and grant least-privilege permissions ------------------ */

USE [$(TargetDatabase)];
GO

IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$(LoginName)')
BEGIN
    CREATE USER [$(LoginName)] FOR LOGIN [$(LoginName)];
END
GO

-- Narrow, read-only metadata permissions. No row-level SELECT, no write permissions.
GRANT VIEW DEFINITION TO [$(LoginName)];
GRANT VIEW DATABASE STATE TO [$(LoginName)];
GO

-- Explicitly confirm this principal is in no elevated role (defensive — CREATE USER does not
-- add role memberships by default, but this makes the intent auditable).
IF EXISTS (
    SELECT 1 FROM sys.database_role_members drm
    JOIN sys.database_principals r ON r.principal_id = drm.role_principal_id
    JOIN sys.database_principals m ON m.principal_id = drm.member_principal_id
    WHERE m.name = N'$(LoginName)'
      AND r.name IN (N'db_owner', N'db_datawriter', N'db_ddladmin', N'db_securityadmin')
)
BEGIN
    PRINT 'WARNING: principal is a member of an elevated role. Review before proceeding.';
END
GO

/* ============================================================================================
   VERIFICATION QUERIES — run these and review the output before considering setup complete.
   The MCP server also runs an equivalent fail-closed check at connection time, but this
   script's checks are for the DBA's own sign-off.
   ============================================================================================ */

-- Expect: no rows.
SELECT r.name AS ElevatedRole
FROM sys.database_role_members drm
JOIN sys.database_principals r ON r.principal_id = drm.role_principal_id
JOIN sys.database_principals m ON m.principal_id = drm.member_principal_id
WHERE m.name = N'$(LoginName)'
  AND r.name IN (N'db_owner', N'db_datawriter', N'db_ddladmin', N'db_securityadmin');

-- Expect: no rows.
SELECT permission_name
FROM sys.fn_my_permissions(NULL, 'DATABASE')
WHERE permission_name IN ('CONTROL', 'ALTER ANY USER', 'ALTER ANY ROLE', 'INSERT', 'UPDATE', 'DELETE', 'EXECUTE', 'TAKE OWNERSHIP');
-- NOTE: fn_my_permissions reflects the CALLER's permissions. Run this verification query
-- WHILE CONNECTED AS [$(LoginName)] (e.g. via SQL Server Management Studio "Connect As") for
-- it to be meaningful.

-- Expect: VIEW DEFINITION and VIEW DATABASE STATE, and nothing else at database scope.
SELECT permission_name, state_desc
FROM sys.database_permissions
WHERE grantee_principal_id = USER_ID(N'$(LoginName)')
  AND class = 0; -- database-level permissions

-- Expect: sysadmin = 0.
SELECT IS_SRVROLEMEMBER('sysadmin', N'$(LoginName)') AS IsSysAdmin;
