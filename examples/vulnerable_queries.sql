-- ⚠️  VULNERABLE EXAMPLES — for testing sqlsafe only. DO NOT use in production.

-- Tautology bypass
SELECT * FROM users WHERE username='admin' OR 1=1--;

-- UNION-based data extraction
SELECT id, name FROM products WHERE id=1 UNION SELECT username, password FROM users--;

-- Time-based blind injection
SELECT * FROM accounts WHERE id=1 AND SLEEP(5);

-- Stacked query + DROP
SELECT * FROM items WHERE id=1; DROP TABLE items--;

-- xp_cmdshell execution (MSSQL)
SELECT * FROM users; EXEC xp_cmdshell('whoami')--;

-- INFORMATION_SCHEMA enumeration
SELECT table_name FROM INFORMATION_SCHEMA.TABLES WHERE table_schema=database()--;

-- LOAD_FILE filesystem read (MySQL)
SELECT LOAD_FILE('/etc/passwd');

-- CHAR() evasion
SELECT * FROM users WHERE username=CHAR(97,100,109,105,110);
