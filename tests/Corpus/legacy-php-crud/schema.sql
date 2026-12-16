CREATE TABLE customers (
    id INT PRIMARY KEY AUTO_INCREMENT,
    company_name VARCHAR(150) NOT NULL,
    contact_email VARCHAR(150) NOT NULL,
    account_tier VARCHAR(50) NOT NULL,
    credit_limit DECIMAL(10, 2) NOT NULL
);

CREATE TABLE invoices (
    id INT PRIMARY KEY AUTO_INCREMENT,
    customer_id INT NOT NULL,
    invoice_number VARCHAR(64) NOT NULL,
    total_amount DECIMAL(10, 2) NOT NULL,
    is_paid TINYINT(1) DEFAULT 0
);

CREATE TABLE users (
    id INT PRIMARY KEY AUTO_INCREMENT,
    email VARCHAR(150) NOT NULL,
    password_hash CHAR(32) NOT NULL,
    role VARCHAR(20) NOT NULL
);

CREATE TABLE comments (
    id INT PRIMARY KEY AUTO_INCREMENT,
    customer_id INT NOT NULL,
    author VARCHAR(100) NOT NULL,
    body TEXT NOT NULL
);
