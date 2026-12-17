CREATE DATABASE IF NOT EXISTS db_kripto_qr;
USE db_kripto_qr;

CREATE TABLE IF NOT EXISTS surat_akademik (
    id INT AUTO_INCREMENT PRIMARY KEY,
    no_surat VARCHAR(100),
    nama_pejabat VARCHAR(150),
    nip_pejabat VARCHAR(50),
    jabatan VARCHAR(150),
    nama_mahasiswa VARCHAR(150),
    nim VARCHAR(50),
    ttl VARCHAR(100),
    fakultas VARCHAR(100),
    prodi VARCHAR(100),
    registrasi_pertama VARCHAR(50),
    tgl_surat VARCHAR(50),
    signature_ed25519 TEXT,
    signature_rsapss TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);