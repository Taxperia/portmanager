"""Yerel (çevrimdışı) güvenlik analizi motoru.

Her bağlantı satırını puanlar ve risk seviyesi + gerekçeler üretir.
Bilgi tabanı: bilinen riskli portlar + bağlama adresi / süreç ayrıcalığı
/ şüpheli konum gibi sezgisel kurallar.
"""

# --- Risk seviyeleri -------------------------------------------------------
LEVEL_INFO = "INFO"
LEVEL_LOW = "LOW"
LEVEL_MEDIUM = "MEDIUM"
LEVEL_HIGH = "HIGH"
LEVEL_CRITICAL = "CRITICAL"

_LEVEL_ORDER = [LEVEL_INFO, LEVEL_LOW, LEVEL_MEDIUM, LEVEL_HIGH, LEVEL_CRITICAL]

# Bilgi tabanı temel seviyesinin puan katkısı (döngüde yarısı uygulanır)
_LEVEL_SCORE = {
    LEVEL_INFO: 4,
    LEVEL_LOW: 12,
    LEVEL_MEDIUM: 30,
    LEVEL_HIGH: 50,
    LEVEL_CRITICAL: 70,
}

_LOOPBACK = {"127.0.0.1", "::1"}
_ANY_ADDR = {"0.0.0.0", "::"}

# Bilinen riskli/kritik portlar: port -> (hizmet, temel seviye, Türkçe açıklama)
PORT_DB: dict[int, tuple[str, str, str]] = {
    20: ("FTP-Data", LEVEL_MEDIUM, "Şifresiz dosya transferi veri kanalı"),
    21: ("FTP", LEVEL_HIGH, "Kimlik bilgileri düz metin gider; anonymous erişim kontrol edilmeli"),
    22: ("SSH", LEVEL_LOW, "Uzaktan yönetim; dışa açıksa kaba kuvvet koruması (fail2ban vb.) önerilir"),
    23: ("Telnet", LEVEL_CRITICAL, "Şifresiz uzaktan yönetim protokolü — oturumlar yakalanabilir; kullanılmamalı"),
    25: ("SMTP", LEVEL_MEDIUM, "Posta sunucusu; açık relay yapılandırması spam suistimaline yol açar"),
    53: ("DNS", LEVEL_MEDIUM, "Dışa açıksa özyinelemeli sorgu suistimali ve DDoS amplifikasyonu riski"),
    67: ("DHCP-Sunucu", LEVEL_LOW, "Yerel ağ adres dağıtımı"),
    69: ("TFTP", LEVEL_HIGH, "Kimlik doğrulaması olmayan dosya transferi"),
    79: ("Finger", LEVEL_HIGH, "Eski kullanıcı bilgi servisi; sistem bilgisi sızdırır"),
    80: ("HTTP", LEVEL_LOW, "Web sunucusu; trafik şifresiz"),
    88: ("Kerberos", LEVEL_MEDIUM, "Kimlik doğrulama servisi; etki alanı ortamında dışa açılmamalı"),
    110: ("POP3", LEVEL_MEDIUM, "Şifresiz posta erişimi; POP3S (995) tercih edilmeli"),
    111: ("RPCBind", LEVEL_HIGH, "RPC port eşleyici; klasik Unix sistemlerde dışa açık olmamalı"),
    113: ("Ident", LEVEL_LOW, "Eski kimlik protokolü; bilgisi sızdırılabilir"),
    135: ("MS-RPC EPMAP", LEVEL_HIGH, "Windows RPC uç nokta eşleyici; dışarıya kesinlikle açılmamalı"),
    137: ("NetBIOS-Ad", LEVEL_HIGH, "NetBIOS ad servisi; ağ keşfi ve bilgisi sızdırma için kullanılır"),
    138: ("NetBIOS-Datagram", LEVEL_HIGH, "NetBIOS datagram servisi (tarayıcı/keşif)"),
    139: ("NetBIOS-Oturum", LEVEL_HIGH, "NetBIOS oturum servisi; dışa açık olmamalı"),
    143: ("IMAP", LEVEL_MEDIUM, "Şifresiz posta erişimi; IMAPS (993) tercih edilmeli"),
    161: ("SNMP", LEVEL_HIGH, "Varsayılan 'public' community string'i sistem bilgisi sızdırır"),
    162: ("SNMP-Trap", LEVEL_MEDIUM, "SNMP trap alıcısı"),
    177: ("XDMCP", LEVEL_HIGH, "Şifresiz uzaktan grafik oturum protokolü"),
    389: ("LDAP", LEVEL_MEDIUM, "Şifresiz dizin servisi; LDAPS (636) tercih edilmeli"),
    443: ("HTTPS", LEVEL_INFO, "Şifreli web trafiği"),
    445: ("SMB", LEVEL_CRITICAL, "Windows dosya paylaşımı; dışa açık SMB (EternalBlue vb.) en sık sömürülen vektörlerden"),
    464: ("Kerberos-kpasswd", LEVEL_LOW, "Kerberos parola değiştirme servisi"),
    514: ("Syslog", LEVEL_MEDIUM, "Log alımı; dışa açıksa log enjeksiyonu mümkündür"),
    587: ("SMTP-Submission", LEVEL_LOW, "Kimlik doğrulamalı posta gönderimi"),
    623: ("IPMI/RMCP", LEVEL_HIGH, "Bant dışı sunucu yönetim arayüzü; zayıf şifreleme geçmişi var"),
    636: ("LDAPS", LEVEL_LOW, "Şifreli dizin servisi"),
    873: ("rsync", LEVEL_HIGH, "Kimlik doğrulamasız rsync modülleri dosya okuma/yazmaya izin verebilir"),
    993: ("IMAPS", LEVEL_INFO, "Şifreli posta erişimi"),
    995: ("POP3S", LEVEL_INFO, "Şifreli posta erişimi"),
    1080: ("SOCKS", LEVEL_MEDIUM, "Açık SOCKS proxy kötüye kullanılabilir"),
    1099: ("Java-RMI", LEVEL_HIGH, "Java RMI kayıt servisi; eski sürümlerde RCE vektörü"),
    1194: ("OpenVPN", LEVEL_LOW, "VPN sunucusu"),
    1433: ("MSSQL", LEVEL_HIGH, "Veritabanı sunucusu; dışa açık olmamalı"),
    1434: ("MSSQL-Keşif", LEVEL_HIGH, "MSSQL UDP keşif servisi; aşırı yük/sorgulama vektörü"),
    1521: ("Oracle-DB", LEVEL_HIGH, "Veritabanı sunucusu; dışa açık olmamalı"),
    1723: ("PPTP", LEVEL_HIGH, "Kırılgan VPN protokolü; modern alternatifler tercih edilmeli"),
    1883: ("MQTT", LEVEL_MEDIUM, "Şifresiz IoT mesajlaşma protokolü"),
    1900: ("SSDP/UPnP", LEVEL_MEDIUM, "UPnP keşif servisi; amplifikasyon ve NAT manipülasyonu riski"),
    2049: ("NFS", LEVEL_HIGH, "Ağ dosya sistemi; dışa açık olmamalı"),
    2181: ("ZooKeeper", LEVEL_HIGH, "Dağıtık koordinasyon servisi; varsayılan kimlik doğrulamasız"),
    2375: ("Docker-API", LEVEL_CRITICAL, "Kimlik doğrulamasız Docker API = makinede kök erişim (RCE)"),
    2376: ("Docker-API-TLS", LEVEL_HIGH, "Docker API; sertifikalar doğru yapılandırılmalı"),
    3000: ("Geliştirme-Sunucusu", LEVEL_LOW, "Node/React dev sunucusu; üretim verisi açığa çıkabilir"),
    3128: ("Squid-Proxy", LEVEL_MEDIUM, "HTTP proxy; açık proxy kötüye kullanımı kontrol edilmeli"),
    3260: ("iSCSI", LEVEL_HIGH, "Depolama blok protokolü; dışa açık olmamalı"),
    3306: ("MySQL", LEVEL_HIGH, "Veritabanı sunucusu; dışa açık olmamalı"),
    3389: ("RDP", LEVEL_CRITICAL, "Uzak Masaüstü; kaba kuvvet ve BlueKeep gibi CVE'lerin birincil hedefi"),
    4444: ("Metasploit/Ters-Kabuk", LEVEL_HIGH, "Yaygın ters kabuk/Metasploit portu; beklenmeyen dinleyici şüphelidir"),
    5000: ("Geliştirme-Sunucusu", LEVEL_LOW, "Flask/UPnP dev sunucusu"),
    5060: ("SIP", LEVEL_MEDIUM, "VoIP sinyalleşme; şifresiz"),
    5353: ("mDNS", LEVEL_LOW, "Ağ keşif servisi (Bonjour/Avahi)"),
    5432: ("PostgreSQL", LEVEL_HIGH, "Veritabanı sunucusu; dışa açık olmamalı"),
    5555: ("Android-ADB", LEVEL_HIGH, "ADB TCP; cihazda tam komut erişimi sağlar"),
    5601: ("Kibana", LEVEL_MEDIUM, "Log/görselleştirme arayüzü; kimlik doğrulama yapılandırılmalı"),
    5672: ("RabbitMQ", LEVEL_MEDIUM, "Mesaj kuyruğu; yönetim eklentisi açık olmamalı"),
    5985: ("WinRM-HTTP", LEVEL_HIGH, "Uzaktan PowerShell; dışa açık olmamalı"),
    5986: ("WinRM-HTTPS", LEVEL_MEDIUM, "Uzaktan PowerShell (şifreli)"),
    6379: ("Redis", LEVEL_CRITICAL, "Varsayılan kimlik doğrulamasız; dışa açık Redis uzaktan kod çalıştırmaya yol açabilir"),
    6443: ("Kubernetes-API", LEVEL_HIGH, "Küme yönetim API'si; dışa açık olmamalı"),
    8000: ("HTTP-Alt", LEVEL_LOW, "Alternatif web/geliştirme portu"),
    8008: ("HTTP-Alt", LEVEL_LOW, "Alternatif web portu"),
    8080: ("HTTP-Alt", LEVEL_LOW, "Yaygın alternatif web/geliştirme portu"),
    8081: ("HTTP-Alt", LEVEL_LOW, "Alternatif web portu"),
    8443: ("HTTPS-Alt", LEVEL_LOW, "Alternatif şifreli web portu"),
    8500: ("Consul", LEVEL_HIGH, "Servis keşif/depolama; varsayılan ACL'siz"),
    8888: ("HTTP-Alt", LEVEL_LOW, "Alternatif web portu (Jupyter vb.)"),
    9000: ("PHP-FPM/Portainer", LEVEL_MEDIUM, "Uygulama/_container yönetim servisi"),
    9092: ("Kafka", LEVEL_MEDIUM, "Mesaj akış servisi"),
    9050: ("Tor-SOCKS", LEVEL_LOW, "Tor SOCKS vekili"),
    9200: ("Elasticsearch", LEVEL_HIGH, "Veri sızıntısı ve eski sürümlerde RCE riski"),
    9300: ("Elasticsearch-Transport", LEVEL_HIGH, "ES küme içi transport portu"),
    11211: ("Memcached", LEVEL_HIGH, "Kimlik doğrulamasız önbellek; amplifikasyon DDoS vektörü"),
    27017: ("MongoDB", LEVEL_CRITICAL, "Varsayılan kimlik doğrulamasız; dışa açık MongoDB sık veri sızıntısı kaynağı"),
}

# Aralıklı bilgi tabanı: (başlangıç, bitiş, hizmet, temel seviye, açıklama)
PORT_RANGES: list[tuple[int, int, str, str, str]] = [
    (5900, 5906, "VNC", LEVEL_HIGH, "VNC genelde zayıf kimlik doğrulama kullanır; dışa açık olmamalı"),
]


def lookup_port(port: int) -> tuple[str, str, str] | None:
    """Portu bilgi tabanında arar; eşleşme varsa (hizmet, seviye, açıklama) döndürür."""
    if port in PORT_DB:
        return PORT_DB[port]
    for start, end, service, level, desc in PORT_RANGES:
        if start <= port <= end:
            return (service, level, desc)
    return None


def _is_loopback(ip: str | None) -> bool:
    if not ip:
        return False
    if ip in _LOOPBACK:
        return True
    return ip.startswith("127.")


def _is_any_addr(ip: str | None) -> bool:
    return ip in _ANY_ADDR


def _is_privileged_user(user: str | None) -> bool:
    if not user:
        return False
    lowered = user.lower()
    return lowered.endswith("system") or lowered == "root" or lowered.endswith("s-1-5-18")


_SUSPICIOUS_MARKERS = ("\\temp\\", "/tmp/", "\\tmp\\", "appdata\\local\\temp", "/downloads/", "\\downloads\\")


def _is_suspicious_path(exe: str | None) -> bool:
    if not exe:
        return False
    lowered = exe.lower()
    return any(marker in lowered for marker in _SUSPICIOUS_MARKERS)


def analyze_row(row: dict) -> dict:
    """Tek bir bağlantı satırını analiz eder.

    Döndürür: {"level", "score", "reasons", "service", "service_desc"}
    """
    reasons: list[str] = []
    score = 0.0

    protocol = row.get("protocol")
    local_ip = row.get("local_ip")
    local_port = row.get("local_port")
    state = row.get("state", "")
    is_udp = protocol == "UDP"
    is_listening = (state == "LISTEN") or (is_udp and not row.get("remote_ip"))
    exposed = is_listening and not _is_loopback(local_ip)

    if not is_listening:
        # ESTABLISHED / TIME_WAIT gibi aktif ama dinlemeyen bağlantılar
        service = lookup_port(local_port)
        return {
            "level": LEVEL_INFO,
            "score": 5,
            "reasons": ["Aktif bağlantı (dinleme değil) — port açılışı bu satırdan değerlendirilmez."],
            "service": service[0] if service else None,
            "service_desc": None,
        }

    # 1) Her dinleyici küçük bir taban puan alır
    score += 10
    reasons.append("Port açık durumda dinleniyor.")

    # 2) Bağlama adresi — dış exposure
    if _is_any_addr(local_ip):
        score += 30
        reasons.append("Tüm ağ arayüzlerine bağlı (0.0.0.0/::) — ağ üzerinden erişilebilir.")
    elif not _is_loopback(local_ip):
        score += 15
        reasons.append(f"Belirli bir ağ arayüzüne bağlı ({local_ip}) — yerel ağdan erişilebilir.")
    else:
        reasons.append("Yalnızca yerel döngü adresine bağlı (127.0.0.1) — dışarıdan erişilemez.")

    # 3) Bilinen port/hizmet
    entry = lookup_port(local_port)
    service = service_desc = None
    if entry:
        service, base_level, desc = entry
        service_desc = desc
        base_score = _LEVEL_SCORE[base_level]
        if _is_loopback(local_ip):
            base_score *= 0.5
            reasons.append(
                f"Bilinen hizmet: {service} (port {local_port}) — {desc}. "
                "Yerel bağlandığı için risk puanı yarıya indirildi."
            )
        else:
            reasons.append(f"Bilinen hizmet: {service} (port {local_port}) — {desc}.")
        score += base_score

    # 4) UDP exposure
    if is_udp and exposed:
        score += 10
        reasons.append("UDP soketi dışa açık — kaynak sahteciliği/amplifikasyon vektörü olabilir.")

    # 5) Süreç ayrıcalığı
    process = row.get("process") or {}
    if _is_privileged_user(process.get("user", row.get("user"))):
        score += 8
        reasons.append("Süreç SYSTEM/root ayrıcalıklarıyla çalışıyor — ele geçirilirse tüm sistem etkilenir.")

    # 6) Şüpheli çalışma konumu
    exe = process.get("exe", row.get("exe"))
    if _is_suspicious_path(exe):
        score += 25
        reasons.append(f"Süreç geçici/şüpheli bir konumdan çalışıyor: {exe}")

    # 7) Standart olmayan yüksek portun dışa açık dinlemesi
    if exposed and local_port >= 1024 and entry is None:
        score += 10
        reasons.append(f"Standart olmayan yüksek port ({local_port}) dışa açık dinliyor.")

    score = min(int(round(score)), 100)

    if score >= 80:
        level = LEVEL_CRITICAL
    elif score >= 60:
        level = LEVEL_HIGH
    elif score >= 40:
        level = LEVEL_MEDIUM
    elif score >= 15:
        level = LEVEL_LOW
    else:
        level = LEVEL_INFO

    return {
        "level": level,
        "score": score,
        "reasons": reasons,
        "service": service,
        "service_desc": service_desc,
    }


def analyze_rows(rows: list[dict]) -> dict:
    """Tüm satırları analiz eder ve özet döndürür: {"rows", "summary"}."""
    by_level = {level: 0 for level in _LEVEL_ORDER}
    listening = 0
    enriched: list[dict] = []

    for row in rows:
        result = analyze_row(row)
        enriched.append({**row, "analysis": result})
        by_level[result["level"]] += 1
        if row.get("state") == "LISTEN" or (row.get("protocol") == "UDP" and not row.get("remote_ip")):
            listening += 1

    summary = {
        "total": len(rows),
        "listening": listening,
        "by_level": by_level,
        "max_score": max((r["analysis"]["score"] for r in enriched), default=0),
    }
    return {"rows": enriched, "summary": summary}
