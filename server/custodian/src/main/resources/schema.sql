-- Every request for a key half, granted or not. No address and no key material is stored.
CREATE TABLE IF NOT EXISTS releases (
    id INT AUTO_INCREMENT PRIMARY KEY,
    shop_origin VARCHAR(100) NOT NULL,
    order_ref VARCHAR(40) NOT NULL,
    outcome VARCHAR(20) NOT NULL,
    at TIMESTAMP NOT NULL
);
