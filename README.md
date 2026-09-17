# Internal CA Management System

This project is a web-based tool for managing an internal Certificate Authority (CA). It allows you to sign CSRs, generate certificates from scratch, revoke certificates, and download certificate files, all under a robust architecture using Flask, Apache, and MySQL.

## 1. System Requirements

- Operating system: Ubuntu/Debian (recommended)
- Web server: Apache2
- Database: MySQL/MariaDB
- Python 3.12+

### Installing Dependencies

Run the following commands in your terminal:

```bash
sudo apt update
sudo apt install apache2 libapache2-mod-wsgi-py3 mysql-server python3-pip python3-pymysql
pip3 install flask cryptography pymysql --break-system-packages
```

## 2. Database Configuration

Access your MySQL server and run:

```sql
CREATE DATABASE pki_db;
CREATE USER 'ca_user'@'localhost' IDENTIFIED BY 'March2026!';
GRANT ALL PRIVILEGES ON pki_db.* TO 'ca_user'@'localhost';
FLUSH PRIVILEGES;

USE pki_db;

CREATE TABLE certs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    cn VARCHAR(255),
    cert_type VARCHAR(50),
    serial_number VARCHAR(64),
    fingerprint VARCHAR(128),
    status ENUM('Válido', 'Revocado') DEFAULT 'Válido',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
```

## 3. Project Structure

Make sure that `/var/www/html/pki/` contains:

- `app.py` — Main application logic
- `app.wsgi` — Apache integration bridge
- `ca_key.pem` — Your CA private key. Protect it with permissions `600`.
- `/templates/` — Contains `index.html` and `details.html`

### Required Permissions

```bash
sudo chown -R www-data:www-data /var/www/html/pki
sudo chmod -R 755 /var/www/html/pki
sudo chmod 600 /var/www/html/pki/ca_key.pem
```

## 4. Apache Configuration

Create the file `/etc/apache2/sites-available/pki.conf`.

### `ports.conf`

```apache
Listen 8000
Listen 8443
```

### `sites-available/pki.conf`

```apache
<VirtualHost *:8000>
    ServerName 192.168.254.12

    RewriteEngine On
    RewriteRule ^ https://%{HTTP_HOST}:8443%{REQUEST_URI} [L,R=301]
</VirtualHost>

<VirtualHost *:8443>
    ServerName 192.168.254.12

    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/your_server.crt
    SSLCertificateKeyFile /etc/ssl/private/your_server.key

    WSGIDaemonProcess pki_app user=www-data group=www-data threads=5
    WSGIScriptAlias / /var/www/html/pki/app.wsgi

    <Directory /var/www/html/pki>
        WSGIProcessGroup pki_app
        WSGIApplicationGroup %{GLOBAL}
        Options -Indexes
        Require all granted
    </Directory>
</VirtualHost>
```

Enable the required modules and site:

```bash
sudo a2enmod wsgi ssl rewrite
sudo a2ensite pki.conf
sudo systemctl restart apache2
```

## 5. Using the System

- **Initialization:** Generate your root CA manually once:

  ```bash
  openssl genrsa -aes256 -out ca_key.pem 2048
  ```

- **Access:** Open [http://192.168.254.12:8000](http://192.168.254.12:8000) in your browser.

### Operations

- **Sign CSR:** Upload `.csr` files generated externally.
- **Generate:** Create new certificates from scratch, such as Web, Machine, or User certificates.
- **Management:** View details, download files, or revoke/delete certificates from the main table.

## 6. Security

- The `ca_key.pem` file is the most critical asset. Keep backups outside the server.
- The system requests the CA password for every operation to prevent the key from remaining permanently exposed in memory.

## 7. Wildcard Certificates

To generate a wildcard certificate, enter `*.site.com` in the **Generate New — Domain or IP** field. No other changes are required.

Certificate filenames begin with `_.<domain>` due to operating-system requirements. You may rename these files or leave them as they are without affecting certificate functionality.

## 8. CA Certificates

CA certificates must initially be generated using OpenSSL with the following commands:

```bash
openssl genrsa -aes256 -out ca_key.pem 2048
openssl req -new -x509 -key ca_key.pem -out ca_cert.pem
```

## 9. Application Certificates

The included certificates can be used to run the application, but replacing them as soon as possible is recommended:

- `Internal_CA_Cisco_Lab.crt`
- `Internal_CA_Cisco_Lab.key`