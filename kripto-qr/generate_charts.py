import os
import time
import numpy as np
import matplotlib.pyplot as plt
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa, padding
from cryptography.hazmat.primitives import hashes

# Buat folder penyimpanan grafik
CHART_DIR = os.path.join('static', 'charts')
os.makedirs(CHART_DIR, exist_ok=True)

# Generasi Pasangan Kunci Simulasi
ed_priv = ed25519.Ed25519PrivateKey.generate()
ed_pub = ed_priv.public_key()

rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
rsa_pub = rsa_priv.public_key()

# Data Uji Standar
raw_payload = "NO:12345/UN.TF/BAKP/KM.00.00/2026|JENIS:Surat Keterangan Akademik|NIM:200101001|NAMA:Budi Santoso|NIP:197801122005011002"
raw_bytes = raw_payload.encode('utf-8')

# Sign Data
sig_ed = ed_priv.sign(raw_bytes)
sig_rsa = rsa_priv.sign(
    raw_bytes, 
    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), 
    hashes.SHA256()
)

def run_benchmark(iterations=1000):
    ed_times = []
    rsa_times = []

    # 1.000 Kali Pengujian Ed25519
    for _ in range(iterations):
        t0 = time.perf_counter()
        ed_pub.verify(sig_ed, raw_bytes)
        t1 = time.perf_counter()
        ed_times.append((t1 - t0) * 1000)  # ms

    # 1.000 Kali Pengujian RSA-PSS
    for _ in range(iterations):
        t0 = time.perf_counter()
        rsa_pub.verify(
            sig_rsa, 
            raw_bytes, 
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), 
            hashes.SHA256()
        )
        t1 = time.perf_counter()
        rsa_times.append((t1 - t0) * 1000)  # ms

    return np.array(ed_times), np.array(rsa_times)

def generate_all_charts():
    print("Sedang menjalankan 1.000 kali pengujian verifikasi...")
    ed_times, rsa_times = run_benchmark(1000)

    algos = ['Ed25519', 'RSA-PSS']
    color_blue = '#1f77b4'

    # Set Style Grafik
    plt.style.use('default')
    plt.rcParams['font.size'] = 11

    # Helper function untuk menambahkan label di atas bar tanpa bertabrakan
    def add_bar_labels(ax, bars, fmt='{:.6f}', offset_ratio=0.03):
        max_y = max([b.get_height() for b in bars]) if bars else 1
        ax.set_ylim(0, max_y * (1 + offset_ratio * 6))  # Memberikan margin atas ekstra
        for bar in bars:
            height = bar.get_height()
            offset = max_y * offset_ratio
            text = fmt.format(height)
            ax.text(
                bar.get_x() + bar.get_width() / 2.0,
                height + offset,
                text,
                ha='center',
                va='bottom',
                fontsize=11,
                fontweight='bold'
            )

    # 1. Grafik Ukuran Signature
    plt.figure(figsize=(8, 4.5), dpi=300)
    ax = plt.gca()
    sig_sizes = [len(sig_ed), len(sig_rsa)]  # 64 vs 256/384
    bars = ax.bar(algos, sig_sizes, color=color_blue, width=0.45)
    plt.title('Perbandingan Ukuran Tanda Tangan Digital', fontsize=13, pad=15)
    plt.xlabel('Algoritma', labelpad=10)
    plt.ylabel('Ukuran (byte)', labelpad=10)
    plt.grid(axis='y', linestyle='--', alpha=0.5)
    add_bar_labels(ax, bars, fmt='{}')
    plt.tight_layout()
    plt.savefig(os.path.join(CHART_DIR, 'grafik_signature_final.png'))
    plt.close()

    # 2. Grafik Ukuran Payload QR Code
    plt.figure(figsize=(8, 4.5), dpi=300)
    ax = plt.gca()
    payload_ed = 311  
    payload_rsa = 735  
    bars = ax.bar(algos, [payload_ed, payload_rsa], color=color_blue, width=0.45)
    plt.title('Perbandingan Ukuran Payload QR Code', fontsize=13, pad=15)
    plt.xlabel('Algoritma', labelpad=10)
    plt.ylabel('Ukuran payload (byte)', labelpad=10)
    plt.grid(axis='y', linestyle='--', alpha=0.5)
    add_bar_labels(ax, bars, fmt='{}')
    plt.tight_layout()
    plt.savefig(os.path.join(CHART_DIR, 'grafik_payload_qr_final.png'))
    plt.close()

    # 3. Grafik Rata-rata Waktu Verifikasi (Mean)
    plt.figure(figsize=(8, 4.5), dpi=300)
    ax = plt.gca()
    means = [np.mean(ed_times), np.mean(rsa_times)]
    bars = ax.bar(algos, means, color=color_blue, width=0.45)
    plt.title('Perbandingan Rata-rata Waktu Verifikasi', fontsize=13, pad=15)
    plt.xlabel('Algoritma', labelpad=10)
    plt.ylabel('Waktu (ms)', labelpad=10)
    plt.grid(axis='y', linestyle='--', alpha=0.5)
    add_bar_labels(ax, bars, fmt='{:.6f}')
    plt.tight_layout()
    plt.savefig(os.path.join(CHART_DIR, 'grafik_rata_rata_final.png'))
    plt.close()

    # 4. Grafik Median Waktu Verifikasi
    plt.figure(figsize=(8, 4.5), dpi=300)
    ax = plt.gca()
    medians = [np.median(ed_times), np.median(rsa_times)]
    bars = ax.bar(algos, medians, color=color_blue, width=0.45)
    plt.title('Perbandingan Median Waktu Verifikasi', fontsize=13, pad=15)
    plt.xlabel('Algoritma', labelpad=10)
    plt.ylabel('Waktu (ms)', labelpad=10)
    plt.grid(axis='y', linestyle='--', alpha=0.5)
    add_bar_labels(ax, bars, fmt='{:.6f}')
    plt.tight_layout()
    plt.savefig(os.path.join(CHART_DIR, 'grafik_median_final.png'))
    plt.close()

    # 5. Grafik Standar Deviasi
    plt.figure(figsize=(8, 4.5), dpi=300)
    ax = plt.gca()
    stds = [np.std(ed_times), np.std(rsa_times)]
    bars = ax.bar(algos, stds, color=color_blue, width=0.45)
    plt.title('Perbandingan Standar Deviasi Waktu Verifikasi', fontsize=13, pad=15)
    plt.xlabel('Algoritma', labelpad=10)
    plt.ylabel('Standar deviasi (ms)', labelpad=10)
    plt.grid(axis='y', linestyle='--', alpha=0.5)
    add_bar_labels(ax, bars, fmt='{:.6f}')
    plt.tight_layout()
    plt.savefig(os.path.join(CHART_DIR, 'grafik_standar_deviasi_final.png'))
    plt.close()

    # 6. Grafik Boxplot Distribusi (1.000 Pengujian)
    plt.figure(figsize=(8, 4.5), dpi=300)
    ax = plt.gca()
    # Menggunakan tick_labels agar kompatibel dengan Matplotlib versi terbaru (3.9+)
    plt.boxplot([ed_times, rsa_times], tick_labels=algos, patch_artist=False)
    plt.title('Distribusi Waktu Verifikasi 1.000 Pengujian', fontsize=13, pad=15)
    plt.xlabel('Algoritma', labelpad=10)
    plt.ylabel('Waktu verifikasi (ms)', labelpad=10)
    plt.grid(axis='y', linestyle='--', alpha=0.5)
    plt.tight_layout()
    plt.savefig(os.path.join(CHART_DIR, 'grafik_distribusi_final.png'))
    plt.close()

    print("Semua grafik berhasil diperbarui dan disimpan di static/charts/")

if __name__ == '__main__':
    generate_all_charts()