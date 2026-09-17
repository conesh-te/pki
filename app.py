import pymysql, pymysql.cursors, datetime, ipaddress, os
from flask import Flask, render_template, request, redirect, send_file, abort, Response, session
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12

app = Flask(__name__)
app.secret_key = 'cisco_pki_secret_key'

db_config = {
    'host': '127.0.0.1', 'user': 'ca_user', 'password': 'March2026!',
    'database': 'pki_db', 'cursorclass': pymysql.cursors.DictCursor
}

def get_db(): return pymysql.connect(**db_config)

def get_visits():
    if not os.path.exists("/var/www/html/pki/visits.txt"): return 0
    with open("/var/www/html/pki/visits.txt", "r") as f:
        content = f.read().strip()
        return int(content) if content.isdigit() else 0

def inc_visits():
    count = get_visits() + 1
    with open("/var/www/html/pki/visits.txt", "w") as f: f.write(str(count))
    return count

def build_subject(cn, ou, o, l, c):
    return x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, o),
        x509.NameAttribute(NameOID.LOCALITY_NAME, l),
        x509.NameAttribute(NameOID.COUNTRY_NAME, c),
    ])

def parse_name(name_obj):
    return {attr.oid._name: attr.value for attr in name_obj}

def add_san_extension(builder, cn):
    try:
        ip = ipaddress.ip_address(cn)
        san = x509.SubjectAlternativeName([x509.IPAddress(ip)])
    except ValueError:
        san = x509.SubjectAlternativeName([x509.DNSName(cn)])
    return builder.add_extension(san, critical=False)

def add_usage_extension(builder, cert_type):
    usage = ExtendedKeyUsageOID.CLIENT_AUTH if cert_type in ['user', 'machine'] else ExtendedKeyUsageOID.SERVER_AUTH
    return builder.add_extension(x509.ExtendedKeyUsage([usage]), critical=False)

@app.route('/')
def index():
    if not session.get('visited'):
        session['visited'] = True
        inc_visits()
    conn = get_db()
    with conn.cursor() as cursor:
        cursor.execute("SELECT * FROM certs")
        certs = cursor.fetchall()
        stats = {"total": len(certs), "activos": sum(1 for c in certs if c['status'] == 'Válido'), "revocados": sum(1 for c in certs if c['status'] == 'Revocado')}
    conn.close()
    return render_template('index.html', certs=certs, stats=stats, visits=get_visits())

@app.route('/sign', methods=['POST'])
def sign():
    csr_file = request.files['csr']
    cert_type = request.form['type']
    pwd = request.form['ca_password'].encode()
    csr = x509.load_pem_x509_csr(csr_file.read())
    with open("/var/www/html/pki/ca_key.pem", "rb") as f:
        ca_key = serialization.load_pem_private_key(f.read(), password=pwd)
    builder = x509.CertificateBuilder().subject_name(csr.subject).issuer_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Mi CA Interna")])
    ).public_key(csr.public_key()).serial_number(x509.random_serial_number()).not_valid_before(
        datetime.datetime.utcnow()).not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=365))
    cn = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    builder = add_san_extension(builder, cn)
    builder = add_usage_extension(builder, cert_type)
    cert = builder.sign(ca_key, hashes.SHA256())
    subject = csr.subject
    ou = next((attr.value for attr in subject if attr.oid == NameOID.ORGANIZATIONAL_UNIT_NAME), 'N/A')
    o = next((attr.value for attr in subject if attr.oid == NameOID.ORGANIZATION_NAME), 'N/A')
    l = next((attr.value for attr in subject if attr.oid == NameOID.LOCALITY_NAME), 'N/A')
    c = next((attr.value for attr in subject if attr.oid == NameOID.COUNTRY_NAME), 'N/A')
    conn = get_db()
    with conn.cursor() as cursor:
        cursor.execute("INSERT INTO certs (cn, cert_type, serial_number, fingerprint, ou, o, l, c) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)", 
                       (cn, cert_type, str(cert.serial_number), cert.fingerprint(hashes.SHA256()).hex(), ou, o, l, c))
    conn.commit()
    conn.close()
    return redirect('/')

@app.route('/generate', methods=['POST'])
def generate():
    cn, ou, o, l, c = request.form['cn'], request.form['ou'], request.form['o'], request.form['l'], request.form['c']
    cert_type = request.form['type']
    pwd = request.form['ca_password'].encode()
    with open("/var/www/html/pki/ca_key.pem", "rb") as f:
        ca_key = serialization.load_pem_private_key(f.read(), password=pwd)
    new_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    builder = x509.CertificateBuilder().subject_name(build_subject(cn, ou, o, l, c)).issuer_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Mi CA Interna")])
    ).public_key(new_key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(
        datetime.datetime.utcnow()).not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=365))
    builder = add_san_extension(builder, cn)
    builder = add_usage_extension(builder, cert_type)
    cert = builder.sign(ca_key, hashes.SHA256())
    safe_name = cn.replace("*", "wildcard").replace("'", "").replace('"', "")
    with open(f"/var/www/html/pki/{safe_name}.key", "wb") as f: f.write(new_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    with open(f"/var/www/html/pki/{safe_name}.crt", "wb") as f: f.write(cert.public_bytes(serialization.Encoding.PEM))
    conn = get_db()
    with conn.cursor() as cursor:
        cursor.execute("INSERT INTO certs (cn, cert_type, serial_number, fingerprint, ou, o, l, c) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)", 
                       (cn, cert_type, str(cert.serial_number), cert.fingerprint(hashes.SHA256()).hex(), ou, o, l, c))
    conn.commit()
    conn.close()
    return redirect('/')

@app.route('/visor', methods=['POST'])
def visor():
    cert_data = request.form.get('cert_text')
    if 'cert_file' in request.files and request.files['cert_file'].filename != '': cert_data = request.files['cert_file'].read()
    try:
        cert = x509.load_pem_x509_certificate(cert_data.encode() if isinstance(cert_data, str) else cert_data)
        details = {
            "Subject": parse_name(cert.subject),
            "Issuer": parse_name(cert.issuer),
            "Serial": hex(cert.serial_number),
            "Vigencia": f"{cert.not_valid_before.strftime('%Y-%m-%d')} a {cert.not_valid_after.strftime('%Y-%m-%d')}",
            "Algoritmo": cert.signature_algorithm_oid._name
        }
        return render_template('visor_result.html', details=details)
    except Exception as e: return f"Error: {e}"

@app.route('/export/p12', methods=['POST'])
def export_p12():
    cn, password = request.form['cn'], request.form['p12_password'].encode()
    safe_name = cn.replace("*", "wildcard").replace("'", "").replace('"', "")
    with open(f"/var/www/html/pki/{safe_name}.crt", "rb") as f: cert = x509.load_pem_x509_certificate(f.read())
    with open(f"/var/www/html/pki/{safe_name}.key", "rb") as f: key = serialization.load_pem_private_key(f.read(), password=None)
    p12 = pkcs12.serialize_key_and_certificates(name=cn.encode(), key=key, cert=cert, cas=None, encryption_algorithm=pkcs12.BestAvailableEncryption(password))
    return Response(p12, mimetype='application/x-pkcs12', headers={'Content-Disposition': f'attachment;filename={safe_name}.p12'})

@app.route('/details/<int:id>')
def details(id):
    conn = get_db()
    with conn.cursor() as cursor:
        cursor.execute("SELECT * FROM certs WHERE id = %s", (id,))
        cert = cursor.fetchone()
    conn.close()
    return render_template('details.html', cert=cert)

@app.route('/download/<type>/<cn>')
def download(type, cn):
    safe_name = cn.replace("*", "wildcard").replace("'", "").replace('"', "")
    return send_file(f"/var/www/html/pki/{safe_name}.{type}", as_attachment=True) if os.path.exists(f"/var/www/html/pki/{safe_name}.{type}") else abort(404)

@app.route('/download/ca')
def download_ca(): return send_file("/var/www/html/pki/ca_cert.pem", as_attachment=True)

@app.route('/delete/<int:id>')
def delete(id):
    conn = get_db()
    with conn.cursor() as cursor:
        cursor.execute("SELECT cn FROM certs WHERE id = %s", (id,))
        res = cursor.fetchone()
        if res:
            safe_name = res['cn'].replace("*", "wildcard").replace("'", "").replace('"', "")
            for ext in ['crt', 'key', 'p12']:
                path = f"/var/www/html/pki/{safe_name}.{ext}"
                if os.path.exists(path): os.remove(path)
            cursor.execute("DELETE FROM certs WHERE id = %s", (id,))
            conn.commit()
    conn.close()
    return redirect('/')

if __name__ == "__main__": app.run()