import type { Locale, ToolId } from './types';

export interface FaqItem {
  q: string;
  a: string;
}

export const TOOL_FAQS: Record<ToolId, Record<Locale, FaqItem[]>> = {
  'elf-pe-binary': {
    en: [
      {
        q: 'Are executables uploaded to a server during ELF/PE/WASM inspection?',
        a: 'No. Layer 1 runs inside a local WebAssembly Web Worker. Only file byte ranges needed for parsing, entropy, strings, and hex paging are read in browser memory.',
      },
      {
        q: 'Which hardening flags does the binary inspector detect?',
        a: 'It checks NX (non-executable stack), PIE/ASLR relocation support, Full vs Partial RELRO, stack canaries, high-entropy packed sections, and suspicious imported APIs.',
      },
      {
        q: 'Can it inspect multi-hundred-megabyte binaries without crashing the browser?',
        a: 'Yes. The Hex Viewer and 2D Byte Map page 64 KB chunks via File.slice() instead of copying the entire binary into DOM memory.',
      },
    ],
    tr: [
      {
        q: 'ELF, PE veya WASM dosyaları analiz sırasında sunucuya yükleniyor mu?',
        a: 'Hayır. Katman 1 tamamen tarayıcınızdaki yerel WebAssembly Web Worker içinde çalışır; hiçbir bayt cihazınızdan dışarı çıkmaz.',
      },
      {
        q: 'Hangi güvenlik ve sertleştirme bayrakları denetlenir?',
        a: 'NX (çalıştırılamaz yığın), PIE/ASLR, Full/Partial RELRO, stack canary, paketlenmiş yüksek entropili bölümler ve şüpheli import API çağrıları kontrol edilir.',
      },
      {
        q: 'Yüzlerce megabaytlık ikili dosyalar tarayıcıyı dondurur mu?',
        a: 'Hayır. Hex görüntüleyici ve entropi taraması File.slice() ile yalnızca 64 KB aralıkları okur; tüm dosya belleğe kopyalanmaz.',
      },
    ],
  },
  'pcap-viewer': {
    en: [
      {
        q: 'What protocols can the browser PCAP/PCAPNG analyzer extract?',
        a: 'It parses Ethernet II, IPv4/IPv6, TCP/UDP flows, DNS QNAME queries, TLS ClientHello SNI hostnames, and JA3 MD5 fingerprints.',
      },
      {
        q: 'Is sensitive packet capture traffic kept private?',
        a: 'Yes. Packet parsing runs locally in Rust compiled to WASM; payloads never cross the network.',
      },
      {
        q: 'Why does it support streaming File.slice() on captures?',
        a: 'Multi-hundred-megabyte captures are scanned sequentially in fixed-size slices inside a Web Worker so UI responsiveness stays smooth.',
      },
    ],
    tr: [
      {
        q: 'Tarayıcıdaki PCAP/PCAPNG çözümleyici hangi protokolleri çıkarır?',
        a: 'Ethernet II, IPv4/IPv6, TCP/UDP akışları, DNS QNAME sorguları, TLS ClientHello SNI alan adları ve JA3 MD5 parmak izlerini çözümler.',
      },
      {
        q: 'Hassas ağ kayıtlarım gizli kalır mı?',
        a: 'Evet. Tüm paket ayrıştırma Rust WASM motoruyla yerel tarayıcı belleğinde gerçekleşir.',
      },
      {
        q: 'Büyük PCAP dosyaları nasıl işlenir?',
        a: 'Dosya Web Worker içinde File.slice() ile parçalı akış olarak okunduğu için arayüz donmadan yüzlerce megabaytlık kayıtlar taranır.',
      },
    ],
  },
  'sqlite-viewer': {
    en: [
      {
        q: 'How can Binray inspect a multi-GB Parquet or SQLite file instantly?',
        a: 'For Parquet, only the trailing bytes containing the Thrift footer and schema metadata are sliced. For SQLite, only header and root B-tree pages are read on demand.',
      },
      {
        q: 'Can I export inspected SQLite table rows?',
        a: 'Yes. Sample rows decoded from table leaf pages can be copied directly as CSV with one click.',
      },
      {
        q: 'Does Binray modify my database file?',
        a: 'No. Files are opened strictly read-only via the browser File API.',
      },
    ],
    tr: [
      {
        q: 'Çok GB boyutundaki Parquet veya SQLite dosyaları nasıl anında açılır?',
        a: 'Parquet için yalnızca sondaki Thrift footer baytları, SQLite için ise başlık ve B-tree kök/yaprak sayfaları File.slice() ile seçilip okunur.',
      },
      {
        q: 'SQLite tablo satırlarını dışa aktarabilir miyim?',
        a: 'Evet. Çözülen örnek satırları tek tıkla CSV biçiminde panoya kopyalayabilirsiniz.',
      },
      {
        q: 'Veri tabanı dosyasında değişiklik yapılır mı?',
        a: 'Hayır. Tarayıcı File API üzerinden yalnızca salt-okunur erişim sağlanır.',
      },
    ],
  },
  'gguf-model': {
    en: [
      {
        q: 'Do I have to load a 40 GB GGUF weight file into RAM to inspect it?',
        a: 'No. Binray only slices the leading metadata and tensor directory header bytes via File.slice(), finishing in milliseconds.',
      },
      {
        q: 'How does the interactive VRAM simulator calculate GPU fit?',
        a: 'It combines weight byte sizes with context window size (2K–128K), KV-cache precision (FP16/Q8_0/Q4_0), and layer/head counts to test 8/16/24/48 GB GPUs.',
      },
      {
        q: 'Are Safetensors checkpoints supported as well?',
        a: 'Yes. Safetensors JSON tensor headers and dtype breakdowns are parsed without reading weight payloads.',
      },
    ],
    tr: [
      {
        q: '40 GB’lık bir GGUF modelini incelemek için tamamını RAM’e yüklemem gerekir mi?',
        a: 'Hayır. Binray yalnızca dosyanın başındaki üstveri ve tensör başlık bölgesini File.slice() ile okuyarak milisaniyeler içinde analiz eder.',
      },
      {
        q: 'VRAM simülatörü GPU uyumluluğunu nasıl hesaplar?',
        a: 'Ağırlık boyutunu seçilen bağlam uzunluğu (2K–128K), KV-cache hassasiyeti (FP16/Q8_0/Q4_0) ve katman/başlık sayısıyla birleştirip 8/16/24/48 GB kartlarla kıyaslar.',
      },
      {
        q: 'Safetensors dosyaları da destekleniyor mu?',
        a: 'Evet. Safetensors JSON başlıkları ve dtype dağılımları gövde ağırlıkları okunmadan çözümlenir.',
      },
    ],
  },
  'pdf-security': {
    en: [
      {
        q: 'How does the PDF auditor catch obfuscated scripts?',
        a: 'It decodes hex-escaped PDF names (such as #4aavaScript) to flag hidden /JavaScript, /JS, /OpenAction, /Launch, /EmbeddedFile, and external URI targets.',
      },
      {
        q: 'What archive threats does it detect in ZIP and TAR files?',
        a: 'It flags ZipSlip path traversal entries (../ or absolute paths), high compression ratio zip-bombs, and encrypted payloads without extracting files.',
      },
      {
        q: 'Is it safe to inspect a suspected phishing PDF here?',
        a: 'Yes. Binray performs pure byte-level structural parsing inside WASM without rendering PDF pages or executing embedded JavaScript.',
      },
    ],
    tr: [
      {
        q: 'PDF denetçisi gizlenmiş betikleri nasıl yakalar?',
        a: 'Hex kodlamalı PDF adlarını (#4aavaScript vb.) çözerek gizli /JavaScript, /JS, /OpenAction, /Launch, /EmbeddedFile ve URI hedeflerini tespit eder.',
      },
      {
        q: 'ZIP ve TAR arşivlerinde hangi tehditler taranır?',
        a: 'Arşivi diske açmadan ZipSlip yol atlama (../), yüksek sıkıştırma oranlı zip-bomb ve şifreli girdileri raporlar.',
      },
      {
        q: 'Şüpheli bir PDF dosyasını burada açmak güvenli mi?',
        a: 'Evet. Sayfalar görsel olarak işlenmez ve gömülü JavaScript çalıştırılmaz; yalnızca WASM içinde yapısal bayt analizi yapılır.',
      },
    ],
  },
  detonate: {
    en: [
      {
        q: 'How does rust-sandbox (rsb) isolate untrusted scripts?',
        a: 'Each execution runs inside rootless Linux namespaces (USER, PID, MOUNT, IPC, UTS, NET), Landlock LSM rules, Seccomp BPF filtering, OverlayFS CoW, and Cgroups v2.',
      },
      {
        q: 'What limits prevent resource exhaustion?',
        a: 'Detonation enforces fail-closed limits of 128 MB RAM, bounded PIDs, 64 KB script size, and a strict 5-second wall-clock timeout.',
      },
      {
        q: 'What artifacts are returned after execution?',
        a: 'You receive stdout/stderr streams, OverlayFS file diffs, DNS/TLS SNI sinkhole events, critical syscalls, and a ready-to-use sandbox.toml profile.',
      },
    ],
    tr: [
      {
        q: 'rust-sandbox (rsb) güvenilmeyen betikleri nasıl izole eder?',
        a: 'Her çalıştırma rootless Linux ad alanları (USER, PID, MOUNT, IPC, UTS, NET), Landlock LSM, Seccomp BPF, OverlayFS CoW ve Cgroups v2 sınırları içinde gerçekleşir.',
      },
      {
        q: 'Kaynak tüketimini durduran sınırlar nelerdir?',
        a: 'Fail-closed varsayılanlarla 128 MB RAM, sınırlı PID sayısı, 64 KB betik boyutu ve kesin 5 saniye zaman aşımı uygulanır.',
      },
      {
        q: 'Çalıştırma sonrasında hangi çıktılar üretilir?',
        a: 'Canlı stdout/stderr çıktıları, OverlayFS dosya farkları, DNS/TLS SNI olayları, syscall özeti ve indirilebilir sandbox.toml profili döndürülür.',
      },
    ],
  },
};
