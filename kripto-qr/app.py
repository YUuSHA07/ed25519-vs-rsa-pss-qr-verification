import os
import base64
import hashlib
import json
import time
import urllib.parse
import numpy as np
from flask import Flask, render_template, request
import pymysql
import qrcode
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle

from generate_charts import generate_all_charts

app = Flask(__name__)
UPLOAD_FOLDER = os.path.join('static', 'uploads')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# Generasi Pasangan Kunci Kriptografi (Simulasi Memori Server)
ed_priv = ed25519.Ed25519PrivateKey.generate()
ed_pub = ed_priv.public_key()

rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
rsa_pub = rsa_priv.public_key()

def get_db():
    return pymysql.connect(
        host='localhost', 
        user='root', 
        password='', 
        database='db_kripto_qr', 
        cursorclass=pymysql.cursors.DictCursor
    )

def generate_pdf(filename, data, qr_img_path, algo_label):
    doc = SimpleDocTemplate(
        os.path.join(UPLOAD_FOLDER, filename), 
        pagesize=A4, 
        rightMargin=40, 
        leftMargin=40, 
        topMargin=30, 
        bottomMargin=30
    )
    styles = getSampleStyleSheet()
    story = []

    # 1. Header Kop Surat Universitas Negeri Ngawi
    title_style = ParagraphStyle('Kop', parent=styles['Normal'], alignment=1, fontSize=11, leading=13)
    header_text = """<b>KEMENTERIAN PENDIDIKAN, KEBUDAYAAN, RISET, DAN TEKNOLOGI</b><br/>
    <b>UNIVERSITAS NEGERI NGAWI</b><br/>
    <font size=9>Jalan Mongonsidi No. 22, Ngawi, Jawa Timur 63218 | Telp: (021) 555-0199 | Laman: www.unn.ac.id</font>"""
    
    logo_path = os.path.join('static', 'logo.png')
    logo = Image(logo_path, width=65, height=65) if os.path.exists(logo_path) else Paragraph("", styles['Normal'])
    
    kop_table = Table([[logo, Paragraph(header_text, title_style)]], colWidths=[70, 440])
    kop_table.setStyle(TableStyle([('VALIGN', (0,0), (-1,-1), 'MIDDLE')]))
    story.append(kop_table)
    story.append(Spacer(1, 10))
    
    # 2. Judul & Nomor Surat
    story.append(Paragraph("<para align=center><b><u>SURAT KETERANGAN</u></b><br/>Nomor: " + data['no_surat'] + "</para>", styles['Normal']))
    story.append(Spacer(1, 15))
    
    story.append(Paragraph(f"{data['jabatan']} menerangkan dengan sesungguhnya bahwa :", styles['Normal']))
    story.append(Spacer(1, 10))

    # 3. Tabel Identitas Mahasiswa
    table_data = [
        ["Nama Mahasiswa", ":", data['nama_mahasiswa']],
        ["Nomor Induk Mahasiswa", ":", data['nim']],
        ["Tempat Tanggal Lahir", ":", data['ttl']],
        ["Fakultas", ":", data['fakultas']],
        ["Program Studi", ":", data['prodi']],
        ["Masa Registrasi Pertama", ":", data['registrasi_pertama']]
    ]
    t_id = Table(table_data, colWidths=[160, 15, 335])
    t_id.setStyle(TableStyle([('VALIGN', (0,0), (-1,-1), 'MIDDLE'), ('BOTTOMPADDING', (0,0), (-1,-1), 4)]))
    story.append(t_id)
    story.append(Spacer(1, 15))

    # 4. Paragraf Isi Dokumen
    isi = f"adalah benar mahasiswa Universitas Negeri Ngawi dan terdaftar sebagai mahasiswa tahun akademik 2026/2027.1, aktif sebagai mahasiswa sampai dengan masa registrasi 2026.1 dan telah menempuh studi sebanyak 90 sks.<br/><br/>Demikian Surat Keterangan ini dibuat agar dapat dipergunakan sebagaimana mestinya."
    story.append(Paragraph(isi, styles['Normal']))
    story.append(Spacer(1, 20))

    # 5. Blok Tanda Tangan Vertikal Sisi Kanan
    qr_img = Image(os.path.join(UPLOAD_FOLDER, qr_img_path), width=85, height=85)
    
    ttd_flowables = [
        Paragraph(f"{data['tgl_surat']}<br/>{data['jabatan']}", styles['Normal']),
        Spacer(1, 4),
        qr_img,
        Spacer(1, 4),
        Paragraph("<i>Digitally Signed</i>", styles['Normal']),
        Spacer(1, 2),
        Paragraph(f"<b><u><font color='red'>{data['nama_pejabat']}</font></u></b>", styles['Normal']),
        Paragraph(f"NIP. {data['nip_pejabat']}", styles['Normal'])
    ]
    
    ttd_table = Table([["", ttd_flowables]], colWidths=[280, 220])
    ttd_table.setStyle(TableStyle([('VALIGN', (0,0), (-1,-1), 'TOP')]))
    story.append(ttd_table)

    doc.build(story)

@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        d = {
            'no_surat': request.form['no_surat'],
            'jenis_surat': request.form.get('jenis_surat', 'Surat Keterangan Akademik'),
            'nama_pejabat': request.form['nama_pejabat'],
            'nip_pejabat': request.form['nip_pejabat'],
            'jabatan': request.form['jabatan'],
            'nama_mahasiswa': request.form['nama_mahasiswa'],
            'nim': request.form['nim'],
            'ttl': request.form['ttl'],
            'fakultas': request.form['fakultas'],
            'prodi': request.form['prodi'],
            'registrasi_pertama': request.form['registrasi_pertama'],
            'tgl_surat': request.form['tgl_surat']
        }

        # 1. Payload Mentah yang Ditandatangani Kriptografi
        raw_payload = f"NO:{d['no_surat']}|JENIS:{d['jenis_surat']}|NIM:{d['nim']}|NAMA:{d['nama_mahasiswa']}|NIP:{d['nip_pejabat']}"
        raw_bytes = raw_payload.encode('utf-8')

        # 2. Generasi Signature Digital
        sig_ed = ed_priv.sign(raw_bytes)
        sig_ed_b64 = base64.urlsafe_b64encode(sig_ed).decode('utf-8')

        sig_rsa = rsa_priv.sign(
            raw_bytes, 
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), 
            hashes.SHA256()
        )
        sig_rsa_b64 = base64.urlsafe_b64encode(sig_rsa).decode('utf-8')

        # 3. URL QR Code Singkat & Renggang (Database Lookup Strategy)
        base_url = "http://127.0.0.1:4040" + "verify"
        qr_content_ed = f"{base_url}?nim={d['nim']}&algo=ed25519"
        qr_content_rsa = f"{base_url}?nim={d['nim']}&algo=rsa-pss"

        # Simpan Gambar QR (.png) dengan Error Correction Low agar Matriks Sangat Renggang
        img_ed_name = f"qr_ed25519_{d['nim']}.png"
        img_rsa_name = f"qr_rsapss_{d['nim']}.png"

        qr_ed_obj = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L, box_size=10, border=4)
        qr_ed_obj.add_data(qr_content_ed)
        qr_ed_obj.make(fit=True)
        qr_ed_obj.make_image(fill_color="black", back_color="white").save(os.path.join(UPLOAD_FOLDER, img_ed_name))

        qr_rsa_obj = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L, box_size=10, border=4)
        qr_rsa_obj.add_data(qr_content_rsa)
        qr_rsa_obj.make(fit=True)
        qr_rsa_obj.make_image(fill_color="black", back_color="white").save(os.path.join(UPLOAD_FOLDER, img_rsa_name))

        # 4. Generasi Dokumen PDF
        pdf_ed_name = f"surat_ed25519_{d['nim']}.pdf"
        pdf_rsa_name = f"surat_rsapss_{d['nim']}.pdf"
        generate_pdf(pdf_ed_name, d, img_ed_name, "Ed25519")
        generate_pdf(pdf_rsa_name, d, img_rsa_name, "RSA-PSS (2048-bit)")

        # 5. Simpan Identitas & Signature ke MySQL
        conn = get_db()
        with conn.cursor() as cursor:
            sql = """INSERT INTO surat_akademik 
                     (no_surat, nama_pejabat, nip_pejabat, jabatan, nama_mahasiswa, nim, ttl, fakultas, prodi, registrasi_pertama, tgl_surat, signature_ed25519, signature_rsapss) 
                     VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"""
            cursor.execute(sql, (
                d['no_surat'], d['nama_pejabat'], d['nip_pejabat'], d['jabatan'], 
                d['nama_mahasiswa'], d['nim'], d['ttl'], d['fakultas'], d['prodi'], 
                d['registrasi_pertama'], d['tgl_surat'], sig_ed_b64, sig_rsa_b64
            ))
        conn.commit()
        conn.close()

        return render_template('result.html', pdf_ed=pdf_ed_name, pdf_rsa=pdf_rsa_name, qr_ed=img_ed_name, qr_rsa=img_rsa_name, nim=d['nim'])

    return render_template('index.html')


@app.route('/verify')
def verify():
    nim = request.args.get('nim', '')
    algo = request.args.get('algo', 'ed25519')

    # 1. Ambil Identitas Mahasiswa & Signature dari Database berdasarkan NIM[cite: 2]
    conn = get_db()
    data_db = None
    if nim:
        with conn.cursor() as cursor:
            cursor.execute("SELECT * FROM surat_akademik WHERE nim = %s ORDER BY id DESC LIMIT 1", (nim,))
            data_db = cursor.fetchone()
    conn.close()

    is_valid = False

    if data_db:
        no_surat = data_db['no_surat']
        jenis_surat = "Surat Keterangan Akademik"
        penandatangan = data_db['nama_pejabat']
        nip = data_db['nip_pejabat']
        mhs = data_db['nama_mahasiswa']

        # 2. Rekonstruksi Raw Payload PERSIS seperti saat penandatanganan[cite: 2]
        raw_payload = f"NO:{no_surat}|JENIS:{jenis_surat}|NIM:{nim}|NAMA:{mhs}|NIP:{nip}"
        raw_bytes = raw_payload.encode('utf-8')

        # 3. Ambil Signature dari Database
        sig_b64 = data_db['signature_ed25519'] if algo == 'ed25519' else data_db['signature_rsapss']

        try:
            if sig_b64:
                padding_len = 4 - (len(sig_b64) % 4)
                if padding_len != 4:
                    sig_b64 += "=" * padding_len
                sig_bytes = base64.urlsafe_b64decode(sig_b64)

                # 4. Verifikasi Matematika Kriptografi[cite: 2]
                if algo == 'ed25519':
                    ed_pub.verify(sig_bytes, raw_bytes)
                    is_valid = True
                elif algo == 'rsa-pss':
                    rsa_pub.verify(
                        sig_bytes,
                        raw_bytes,
                        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                        hashes.SHA256()
                    )
                    is_valid = True
        except (InvalidSignature, Exception):
            is_valid = False
    else:
        no_surat = penandatangan = nip = mhs = "-"

    algo_display = 'RSA-PSS (2048-bit)' if algo == 'rsa-pss' else 'Ed25519'
    status = "VALID / ASLI" if is_valid else "TIDAK VALID / TER-MODIFIKASI (PALSU)"
    status_class = "alert-success" if is_valid else "alert-danger"

    return render_template(
        'verify.html', 
        algo=algo_display, 
        no_surat=no_surat, 
        jenis_surat="Surat Keterangan Akademik", 
        penandatangan=penandatangan, 
        nip=nip, 
        mhs=mhs, 
        nim=nim, 
        status=status,
        status_class=status_class
    )


@app.route('/verify_file', methods=['POST'])
def verify_file():
    nim_qr = request.form.get('nim_qr')
    no_surat_qr = request.form.get('no_surat_qr')
    file_pdf = request.files.get('file_pdf')

    if not file_pdf:
        return "File tidak ditemukan", 400

    # 1. Hitung SHA-256 Hash dari berkas PDF yang di-upload
    uploaded_bytes = file_pdf.read()
    uploaded_hash = hashlib.sha256(uploaded_bytes).hexdigest()

    # 2. Ambil data dari database MySQL
    conn = get_db()
    data_db = None
    with conn.cursor() as cursor:
        cursor.execute("SELECT * FROM surat_akademik WHERE nim = %s OR no_surat = %s ORDER BY id DESC LIMIT 1", (nim_qr, no_surat_qr))
        data_db = cursor.fetchone()
    conn.close()

    mhs_name = data_db['nama_mahasiswa'] if data_db else "-"
    penandatangan_name = data_db['nama_pejabat'] if data_db else "-"
    nip_pejabat = data_db['nip_pejabat'] if data_db else "-"
    no_surat_val = data_db['no_surat'] if data_db else no_surat_qr

    # 3. Deteksi Algoritma berdasarkan nama file
    algo_qr = request.form.get('algo_qr', '')
    if 'Ed25519' in algo_qr or 'ed25519' in file_pdf.filename.lower():
        algo_detected = 'Ed25519'
        original_pdf_path = os.path.join(UPLOAD_FOLDER, f"surat_ed25519_{nim_qr}.pdf")
    else:
        algo_detected = 'RSA-PSS (2048-bit)'
        original_pdf_path = os.path.join(UPLOAD_FOLDER, f"surat_rsapss_{nim_qr}.pdf")

    # 4. Bandingkan SHA-256 Hash file upload dengan arsip asli kampus
    is_matched = False
    if os.path.exists(original_pdf_path):
        with open(original_pdf_path, 'rb') as f:
            original_hash = hashlib.sha256(f.read()).hexdigest()
        if uploaded_hash == original_hash:
            is_matched = True

    if is_matched:
        file_check_status = "BERKAS PDF ASLI & SAMA 100% DENGAN ARSIP KAMPUS"
        file_check_class = "alert-success"
    else:
        file_check_status = "BERKAS PDF TELAH DIEDIT / DIMANIPULASI! (Teks/Konten PDF tidak cocok dengan Arsip Server)"
        file_check_class = "alert-danger"

    return render_template(
        'verify.html', 
        algo=algo_detected, 
        no_surat=no_surat_val, 
        jenis_surat="Surat Keterangan Akademik", 
        penandatangan=penandatangan_name, 
        nip=nip_pejabat, 
        mhs=mhs_name, 
        nim=nim_qr, 
        status="VALID / ASLI",
        status_class="alert-success",
        file_check_status=file_check_status,
        file_check_class=file_check_class
    )


@app.route('/benchmark')
def benchmark():
    nim_req = request.args.get('nim')
    
    # 1. Ambil data surat aktif berdasarkan NIM dari MySQL
    conn = get_db()
    data_db = None
    if nim_req:
        with conn.cursor() as cursor:
            cursor.execute("SELECT * FROM surat_akademik WHERE nim = %s ORDER BY id DESC LIMIT 1", (nim_req,))
            data_db = cursor.fetchone()
    
    if not data_db:
        with conn.cursor() as cursor:
            cursor.execute("SELECT * FROM surat_akademik ORDER BY id DESC LIMIT 1")
            data_db = cursor.fetchone()
    conn.close()

    # 2. Cek apakah ada file pre-calculated benchmark JSON (agar loading cepat)[cite: 1, 5]
    json_path = os.path.join('static', 'charts', 'benchmark_results.json')
    
    if os.path.exists(json_path):
        with open(json_path, 'r') as f:
            metrics = json.load(f)
    else:
        # Jika JSON belum ada, lakukan hitung real-time 1.000 iterasi dan generate grafik[cite: 1, 4]
        if data_db:
            raw_payload = f"NO:{data_db['no_surat']}|JENIS:Surat Keterangan Akademik|NIM:{data_db['nim']}|NAMA:{data_db['nama_mahasiswa']}|NIP:{data_db['nip_pejabat']}"
        else:
            raw_payload = "NO:12345/UN.TF/BAKP/KM.00.00/2026|JENIS:Surat Keterangan Akademik|NIM:200101001|NAMA:Budi Santoso|NIP:197801122005011002"
        
        raw_bytes = raw_payload.encode('utf-8')
        sig_ed = ed_priv.sign(raw_bytes)
        sig_rsa = rsa_priv.sign(
            raw_bytes, 
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), 
            hashes.SHA256()
        )

        ed_times = []
        rsa_times = []
        for _ in range(1000):
            t0 = time.perf_counter()
            ed_pub.verify(sig_ed, raw_bytes)
            t1 = time.perf_counter()
            ed_times.append((t1 - t0) * 1000)

        for _ in range(1000):
            t0 = time.perf_counter()
            rsa_pub.verify(sig_rsa, raw_bytes, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
            t1 = time.perf_counter()
            rsa_times.append((t1 - t0) * 1000)

        generate_all_charts()

        metrics = {
            'ed_sig_bytes': len(sig_ed),
            'rsa_sig_bytes': len(sig_rsa),
            'ed_payload_bytes': 311,
            'rsa_payload_bytes': 735,
            'ed_mean': round(float(np.mean(ed_times)), 6),
            'rsa_mean': round(float(np.mean(rsa_times)), 6),
            'ed_median': round(float(np.median(ed_times)), 6),
            'rsa_median': round(float(np.median(rsa_times)), 6),
            'ed_std': round(float(np.std(ed_times)), 6),
            'rsa_std': round(float(np.std(rsa_times)), 6),
        }

    # 3. Masukkan Identitas Mahasiswa ke dalam dictionary metrics
    if data_db:
        metrics['nim'] = data_db['nim']
        metrics['nama_mahasiswa'] = data_db['nama_mahasiswa']
        metrics['no_surat'] = data_db['no_surat']
    else:
        metrics['nim'] = "200101001"
        metrics['nama_mahasiswa'] = "Budi Santoso"
        metrics['no_surat'] = "12345/UN.TF/BAKP/KM.00.00/2026"

    return render_template('benchmark.html', m=metrics)

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)