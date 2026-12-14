/* ============================================================================================
   SqlServer.Mcp.Execution — Authorized Execution Principal Setup Template
   ============================================================================================

   STATUS: TEMPLATE ONLY. NOT EXECUTED BY THIS TOOL, BY CLAUDE CODE, OR BY ANY AGENT.

   This script must be reviewed and run MANUALLY by a DBA against ONE target database at a
   time (Dev or Preprod — never Production). Replace the placeholder names before running.
   Nothing in this repository executes this script automatically; it is provided purely as a
   documented, reviewable starting point.

   THIS PRINCIPAL IS NOT THE SAME AS, AND MUST NEVER REUSE, THE METADATA-ONLY PRINCIPAL CREATED
   BY dba-setup-template.sql. SqlServer.Mcp.Execution requires its own, independently
   provisioned SQL login, stored under its own Windows Credential Manager key
   (ExecutionCredentialKey), distinct from the metadata path's CredentialKey —
   EnvironmentRegistry refuses to start if the two keys are configured identically. See
   docs/SECURITY.md "Execution authorization boundary" for why process separation alone is not
   treated as sufficient for execution, and why this credential independence is the control
   this project relies on instead.

   Effective permissions model
   ----------------------------
   This template grants ONLY what is needed to run the specific kinds of scripts your
   organization intends to approve through this workflow — there is no generic "execution
   role" in SQL Server, so a DBA must deliberately choose which of the GRANT statements below
   (or others) actually apply, based on what your organization has decided this path may do.
   Suggested starting points, UNCOMMENT ONLY WHAT YOU INTEND TO ALLOW:

     - db_datawriter: if approved scripts may INSERT/UPDATE/DELETE application data.
     - db_ddladmin: if approved scripts may CREATE/ALTER/DROP schema objects (tables, indexes,
       procedures, views, etc.).
     - EXECUTE on specific schemas/procedures: a narrower alternative to db_ddladmin/db_datawriter
       when approved scripts only ever call a known, bounded set of stored procedures.

   Explicitly NOT granted by this template, and NEVER appropriate for this principal:
     - sysadmin, db_owner, db_securityadmin
     - CONTROL SERVER, ALTER ANY LOGIN, ALTER ANY SERVER ROLE
     - Any permission on a database other than the one this login is scoped to — this
       project's own application-level checks never span databases, and the database
       principal itself should not be able to either (see docs/LIMITATIONS.md "Authorized SQL
       script execution" for why the application-level database-name check is not, by itself,
       a substitute for this).

   This template deliberately leaves the actual scope choice to a human DBA, informed by what
   your organization has actually decided to allow through this workflow — there is no safe
   generic default broader than "grant nothing until you decide."
   ============================================================================================ */

:setvar TargetDatabase "REPLACE_WITH_DATABASE_NAME"
:setvar LoginName "REPLACE_WITH_EXECUTION_LOGIN_NAME"   -- e.g. svc_mcp_execution_dev — NEVER reuse the metadata-only login name
:setvar SqlLoginPassword "REPLACE_BEFORE_RUNNING"       -- the DBA sets a strong password out-of-band; never paste it into this file, a ticket, or chat

USE master;
GO

/* ---- 1. Create a dedicated SQL Server login ---------------------------------------------- */
-- SQL authentication is used deliberately here, even where the metadata path uses Windows
-- Integrated Authentication — see the file header above for why. This is the one credential
-- SqlServer.Mcp.Execution's own appsettings.json (ExecutionCredentialKey) will reference, via
-- the Setup utility's Windows Credential Manager entry — never typed anywhere else.
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'$(LoginName)')
BEGIN
    CREATE LOGIN [$(LoginName)] WITH PASSWORD = N'$(SqlLoginPassword)', CHECK_POLICY = ON;
END
GO

/* ---- 2. Create the database user ---------------------------------------------------------- */

USE [$(TargetDatabase)];
GO

IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$(LoginName)')
BEGIN
    CREATE USER [$(LoginName)] FOR LOGIN [$(LoginName)];
END
GO

/* ---- 3. Grant ONLY what your organization has decided to allow (see header) --------------- */

-- Uncomment only the lines matching what approved scripts through this workflow may actually do:

-- ALTER ROLE db_datawriter ADD MEMBER [$(LoginName)];   -- INSERT/UPDATE/DELETE on application data
-- ALTER ROLE db_ddladmin ADD MEMBER [$(LoginName)];      -- CREATE/ALTER/DROP schema objects
-- GRANT EXECUTE ON SCHEMA::dbo TO [$(LoginName)];        -- narrower: only stored procedure calls
GO

/* ============================================================================================
   VERIFICATION QUERIES — run these and review the output before considering setup complete.
   ============================================================================================ */

-- Expect: sysadmin = 0, and no membership in db_owner/db_securityadmin.
SELECT IS_SRVROLEMEMBER('sysadmin', N'$(LoginName)') AS IsSysAdmin;

SELECT r.name AS RoleMembership
FROM sys.database_role_members drm
JOIN sys.database_principals r ON r.principal_id = drm.role_principal_id
JOIN sys.database_principals m ON m.principal_id = drm.member_principal_id
WHERE m.name = N'$(LoginName)';
-- Review this list against what your organization actually decided to grant in step 3 —
-- anything beyond that is a sign this principal was over-provisioned.

-- Expect: only the permissions this template's step 3 actually granted, nothing broader.
SELECT permission_name, state_desc
FROM sys.database_permissions
WHERE grantee_principal_id = USER_ID(N'$(LoginName)')
  AND class = 0; -- database-level permissions
