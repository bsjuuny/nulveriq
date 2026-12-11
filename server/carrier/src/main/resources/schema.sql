-- Only ciphertext is stored. Plaintext addresses exist in memory while one is being revealed.
CREATE TABLE IF NOT EXISTS shipments (
    id VARCHAR(40) PRIMARY KEY,
    shop_origin VARCHAR(100) NOT NULL,
    order_ref VARCHAR(40) NOT NULL,
    enc VARCHAR(200),
    ciphertext VARCHAR(4000),
    status VARCHAR(20) NOT NULL,
    views INT NOT NULL DEFAULT 0,
    expires_at TIMESTAMP NOT NULL,
    UNIQUE (shop_origin, order_ref)
);
