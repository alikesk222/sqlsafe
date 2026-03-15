-- Safe parameterized-style queries (no user input concatenation)
SELECT id, username, email FROM users WHERE id = %s;

SELECT product_name, price FROM products WHERE category = %s ORDER BY price ASC;

INSERT INTO orders (user_id, product_id, quantity) VALUES (%s, %s, %s);

UPDATE users SET last_login = NOW() WHERE id = %s;

DELETE FROM sessions WHERE expires_at < NOW();

SELECT COUNT(*) FROM audit_log WHERE action = %s AND created_at >= %s;
