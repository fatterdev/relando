package scenario

// baselineSQL is the demo delivery artifact. The simulated Agent does not run
// it; the Engine stores it content-addressed and the plan/evidence reference
// the real hash. A real deployment would apply it through a store executor.
const baselineSQL = `-- relando demo: SQL Server baseline 2026.12
-- Applied by exec.statement_batch through a store executor on a real host.
ALTER DATABASE [app] SET RECOVERY SIMPLE WITH NO_WAIT;
GO
EXEC sp_configure 'max degree of parallelism', 4;
RECONFIGURE WITH OVERRIDE;
GO
EXEC sp_configure 'backup compression default', 1;
RECONFIGURE WITH OVERRIDE;
GO
ALTER DATABASE [app] SET PAGE_VERIFY CHECKSUM WITH NO_WAIT;
GO
`
