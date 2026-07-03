use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;
use std::io::{self, Write};

fn banner() {
    println!("======================================");
    println!("           MR.CODE SECURITY           ");
    println!("        Bug Hunter Toolkit v1.0       ");
    println!("======================================\n");
}

fn menu() {
    println!("=== PILIH FITUR ===");
    println!("1.  Pemindai Port Terbuka");
    println!("2.  Deteksi Celah XSS");
    println!("3.  Deteksi Celah SQL Injection");
    println!("4.  Cari Folder Tersembunyi");
    println!("5.  Resolusi Domain & Info IP");
    println!("6.  Cek Respons Server");
    println!("0.  Keluar\n");
}

fn scan_port() {
    print!("[MR.CODE] Masukkan IP/Domain target: ");
    io::stdout().flush().unwrap();
    let mut host = String::new();
    io::stdin().read_line(&mut host).unwrap();
    let host = host.trim();
    
    let ports = [21, 22, 80, 443, 3306, 5432, 8080, 8443];
    println!("[MR.CODE] Memindai port umum...");

    for &p in &ports {
        let addr = format!("{}:{}", host, p);
        match TcpStream::connect_timeout(&addr.parse().unwrap(), Duration::from_secs(1)) {
            Ok(_) => println!("[+] Port {} TERBUKA", p),
            Err(_) => println!("[-] Port {} Tertutup", p),
        }
    }
}

fn cek_xss() {
    print!("[MR.CODE] Masukkan URL lengkap: ");
    io::stdout().flush().unwrap();
    let mut url = String::new();
    io::stdin().read_line(&mut url).unwrap();
    let url = url.trim();

    let payloads = [
        "<script>alert('mrcode')</script>",
        "\"><img src=x onerror=alert(1)>",
        "'><script>alert(1)</script>"
    ];

    println!("[MR.CODE] Menguji celah XSS...");
    let mut aman = true;
    for pay in payloads {
        let link = format!("{}?q={}", url, pay);
        match ureq::get(&link).timeout(Duration::from_secs(5)).call() {
            Ok(res) => {
                let body = res.into_string().unwrap_or_default();
                if body.contains(pay) || body.contains("alert(") {
                    println!("[!] Kemungkinan RENTAN XSS! Contoh: {}", pay);
                    aman = false;
                    break;
                }
            }
            Err(_) => continue,
        }
    }
    if aman { println!("[✓] Tidak ditemukan celah XSS dasar"); }
}

fn cek_sqli() {
    print!("[MR.CODE] Masukkan URL lengkap (ada parameter misal ?id=1): ");
    io::stdout().flush().unwrap();
    let mut url = String::new();
    io::stdin().read_line(&mut url).unwrap();
    let url = url.trim();

    let tanda = ["'", "' OR '1'='1", "'--", " AND 1=1--"];
    println!("[MR.CODE] Menguji celah SQL Injection...");
    let mut aman = true;

    for t in tanda {
        let link = format!("{}{}", url, t);
        match ureq::get(&link).timeout(Duration::from_secs(5)).call() {
            Ok(res) => {
                let body = res.into_string().unwrap_or_default().to_lowercase();
                if body.contains("mysql") || body.contains("error") || body.contains("syntax") || body.contains("database") {
                    println!("[!] Kemungkinan RENTAN SQL INJECTION!");
                    aman = false;
                    break;
                }
            }
            Err(_) => continue,
        }
    }
    if aman { println!("[✓] Tidak ditemukan celah SQLi dasar"); }
}

fn cari_folder() {
    print!("[MR.CODE] Masukkan URL dasar (contoh: http://situs.com): ");
    io::stdout().flush().unwrap();
    let mut url = String::new();
    io::stdin().read_line(&mut url).unwrap();
    let url = url.trim();

    let path = ["/admin", "/login", "/backup", "/.git", "/api", "/robots.txt", "/config", "/phpinfo.php"];
    println!("[MR.CODE] Mencari folder/halaman tersembunyi...");

    for p in path {
        let link = format!("{}{}", url, p);
        match ureq::get(&link).timeout(Duration::from_secs(3)).call() {
            Ok(res) if res.status() == 200 => println!("[+] Ditemukan: {}", link),
            Ok(res) if res.status() == 403 => println!("[🔒] Terlarang: {}", link),
            _ => continue,
        }
    }
}

fn info_dns() {
    print!("[MR.CODE] Masukkan Domain/IP: ");
    io::stdout().flush().unwrap();
    let mut target = String::new();
    io::stdin().read_line(&mut target).unwrap();
    let target = target.trim();

    println!("[MR.CODE] Mengambil info...");
    match (target, 80).to_socket_addrs() {
        Ok(mut addr) => {
            while let Some(ip) = addr.next() {
                println!("[i] Alamat IP: {}", ip.ip());
            }
        }
        Err(_) => println!("[x] Gagal meresolusi alamat"),
    }
}

fn cek_status() {
    print!("[MR.CODE] Masukkan URL lengkap: ");
    io::stdout().flush().unwrap();
    let mut url = String::new();
    io::stdin().read_line(&mut url).unwrap();
    let url = url.trim();

    println!("[MR.CODE] Memeriksa respons...");
    match ureq::get(url).timeout(Duration::from_secs(5)).call() {
        Ok(res) => println!("[✓] Status: {} - Terhubung", res.status()),
        Err(e) => println!("[x] Kesalahan: {}", e),
    }
}

fn main() {
    banner();
    loop {
        menu();
        print!("[MR.CODE] Pilihanmu: ");
        io::stdout().flush().unwrap();

        let mut pilih = String::new();
        io::stdin().read_line(&mut pilih).unwrap();
        match pilih.trim() {
            "1" => scan_port(),
            "2" => cek_xss(),
            "3" => cek_sqli(),
            "4" => cari_folder(),
            "5" => info_dns(),
            "6" => cek_status(),
            "0" => { println!("\n[MR.CODE] Sampai jumpa!"); break; }
            _ => println!("[x] Pilihan tidak tersedia!"),
        }

        print!("\nTekan Enter kembali ke menu...");
        io::stdout().flush().unwrap();
        let _ = io::stdin().read_line(&mut String::new());
        println!("\n------------------------------------\n");
    }
}

