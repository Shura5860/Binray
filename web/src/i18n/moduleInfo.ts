import type { Locale } from './types';

export interface ModuleInfoEntry {
  id: '01' | '02' | '03' | '04' | '05' | '06';
  route: string;
  layer: 'wasm' | 'sandbox';
  formats: string;
  copy: Record<
    Locale,
    {
      title: string;
      summary: string;
      bullets: [string, string, string];
      cta: string;
    }
  >;
}

export const MODULE_INFO: ModuleInfoEntry[] = [
  {
    id: '01',
    route: '/inspect/elf-pe-binary',
    layer: 'wasm',
    formats: 'ELF · PE/EXE · Mach-O · WASM',
    copy: {
      en: {
        title: 'Static Anatomy — Binary & Malware X-Ray',
        summary:
          'Inspect compiled executables and WebAssembly modules completely inside browser memory without uploading samples.',
        bullets: [
          'Verify binary hardening flags: NX, PIE, Full RELRO, Stack Canary, and ASLR.',
          'Spot packed or obfuscated payloads via per-section Shannon entropy heatmaps.',
          'Browse imports, exports, entrypoints, and extracted URL/IP/domain indicators.',
        ],
        cta: 'Open Binary Inspector →',
      },
      tr: {
        title: 'Statik Anatomi — İkili Dosya ve Malware Röntgeni',
        summary:
          'Derlenmiş çalıştırılabilir dosyaları ve WebAssembly modüllerini sunucuya yüklemeden doğrudan tarayıcı belleğinde inceler.',
        bullets: [
          'NX, PIE, Full RELRO, Stack Canary ve ASLR güvenlik sertleştirmelerini kontrol eder.',
          'Bölüm bazlı Shannon entropi haritasıyla sıkıştırılmış veya şifreli yükleri tespit eder.',
          'İçe/dışa aktarım tablolarını ve gömülü URL/IP/alan adı göstergelerini çıkarır.',
        ],
        cta: 'İkili Dosya İnceleyiciyi Aç →',
      },
    },
  },
  {
    id: '02',
    route: '/inspect/pcap-viewer',
    layer: 'wasm',
    formats: 'PCAP · PCAPNG · DNS · TLS SNI',
    copy: {
      en: {
        title: 'PCAP & Network Forensics',
        summary:
          'Stream network packet captures locally in a Web Worker to surface contacted domains, handshakes, and suspicious flows.',
        bullets: [
          'Extract DNS queries, resolved targets, and anomalous high-frequency lookups.',
          'Decode TLS ClientHello Server Name Indication (SNI) and JA3 MD5 fingerprints.',
          'Visualize host-to-host communication topology and top byte/packet conversations.',
        ],
        cta: 'Open PCAP Viewer →',
      },
      tr: {
        title: 'PCAP & Ağ Adli Analizi',
        summary:
          'Ağ paketi kayıtlarını yerel Web Worker akışıyla okuyarak erişilen alan adlarını, el sıkışmaları ve şüpheli akışları çıkarır.',
        bullets: [
          'DNS sorgularını, hedeflerini ve anormal trafik yoğunluklarını listeler.',
          'TLS ClientHello SNI alan adlarını ve JA3 MD5 parmak izlerini çözer.',
          'Uçlar arası iletişim topolojisini ve en yoğun trafik akışlarını görselleştirir.',
        ],
        cta: 'Ağ Çözümleyiciyi Aç →',
      },
    },
  },
  {
    id: '03',
    route: '/sandbox/detonate',
    layer: 'sandbox',
    formats: 'Python · Node.js · Shell · sandbox.toml',
    copy: {
      en: {
        title: 'Isolated Sandbox (Layer 2 — Opt-In Server)',
        summary:
          'Execute untrusted snippets on demand inside an isolated Linux worker powered by rust-sandbox and export a ready policy.',
        bullets: [
          'Isolated via clone3 namespaces, Landlock LSM, Seccomp-BPF, and Cgroups v2 (5s / 128 MB).',
          'Tracks added, modified, and deleted paths on an ephemeral OverlayFS Copy-on-Write layer.',
          'Captures blocked DNS/TLS attempts via smoltcp sinkhole and generates least-privilege sandbox.toml.',
        ],
        cta: 'Launch Sandbox Terminal →',
      },
      tr: {
        title: 'İzole Sandbox (Katman 2 — İsteğe Bağlı Sunucu)',
        summary:
          'Güvenilmeyen betikleri rust-sandbox tabanlı izole Linux ortamında çalıştırıp canlı davranış raporu ve sandbox.toml üretir.',
        bullets: [
          'clone3 ad alanları, Landlock LSM, Seccomp-BPF ve Cgroups v2 ile (5 sn / 128 MB) sınırlanır.',
          'Geçici OverlayFS CoW katmanında eklenen, değişen ve silinen tüm dosya farklarını kaydeder.',
          'smoltcp sinkhole ile ağ çıkış denemelerini yakalar ve en az yetkili sandbox.toml çıktısı verir.',
        ],
        cta: 'Sandbox Terminalini Aç →',
      },
    },
  },
  {
    id: '04',
    route: '/inspect/gguf-model',
    layer: 'wasm',
    formats: 'GGUF v3 · Safetensors · KV-Cache',
    copy: {
      en: {
        title: 'Model & VRAM Telemetry',
        summary:
          'Read multi-gigabyte LLM weights via header range slices without loading tensors into RAM and calculate exact VRAM needs.',
        bullets: [
          'Inspect architecture parameters, context length, tensor counts, and quantization types.',
          'Simulate real-time VRAM usage across 2K–128K context windows and Q4_0 / Q8_0 / FP16 KV-cache.',
          'Check Safetensors headers and metadata cleanly without executing pickle deserializers.',
        ],
        cta: 'Open Model Inspector →',
      },
      tr: {
        title: 'Model & VRAM Telemetrisi',
        summary:
          'Çok GB boyutundaki yapay zeka modellerinin yalnızca başlık baytlarını okuyarak yapısını ve gereken VRAM miktarını hesaplar.',
        bullets: [
          'Mimari parametrelerini, bağlam uzunluğunu, tensör sayılarını ve quantization tiplerini listeler.',
          '2K–128K bağlam ve Q4_0 / Q8_0 / FP16 KV-Cache ayarları için canlı VRAM gereksinimini simüle eder.',
          'Safetensors başlık ve üstverilerini güvenli şekilde, pickle kodu çalıştırmadan inceler.',
        ],
        cta: 'VRAM Hesaplayıcıyı Aç →',
      },
    },
  },
  {
    id: '05',
    route: '/inspect/sqlite-viewer',
    layer: 'wasm',
    formats: 'SQLite 3 · Apache Parquet',
    copy: {
      en: {
        title: 'Data & Storage Schemas',
        summary:
          'Explore local SQLite B-tree tables and Apache Parquet columnar schemas directly in browser memory via File.slice().',
        bullets: [
          'Browse CREATE TABLE SQL definitions, page sizes, and sample records from SQLite databases.',
          'Decode Apache Parquet PAR1 Thrift footers, column encodings, compression codecs, and row groups.',
          'Triage large analytical dumps locally without uploading proprietary datasets to external tools.',
        ],
        cta: 'Open Data Explorer →',
      },
      tr: {
        title: 'Veri & Depolama Şemaları',
        summary:
          'Yerel SQLite veri tabanlarını ve Apache Parquet sütun şemalarını File.slice() okumalarıyla doğrudan tarayıcıda inceler.',
        bullets: [
          'SQLite B-tree tablolarını, sayfa boyutlarını ve örnek satır kayıtlarını anında listeler.',
          'Parquet PAR1 Thrift altbilgisini, sütun tiplerini, sıkıştırma kodeklerini ve row-group yapısını çözer.',
          'Hassas veri setlerini üçüncü taraf araçlara yüklemeden saniyeler içinde denetlemenizi sağlar.',
        ],
        cta: 'Veri Gezginini Aç →',
      },
    },
  },
  {
    id: '06',
    route: '/inspect/pdf-security',
    layer: 'wasm',
    formats: 'PDF · ZIP · TAR',
    copy: {
      en: {
        title: 'Document & Archive Audit',
        summary:
          'Audit suspicious PDFs and compressed archives for hidden script triggers, path traversal, and decompression bombs.',
        bullets: [
          'Flag PDF /JavaScript, /OpenAction, /Launch triggers, obfuscated names, and embedded URIs.',
          'Scan ZIP and TAR headers for ../ ZipSlip directory traversal and unsafe symlinks.',
          'Detect high-ratio compression bombs purely from central directory headers without extracting.',
        ],
        cta: 'Open Document Auditor →',
      },
      tr: {
        title: 'Belge & Arşiv Denetimi',
        summary:
          'Şüpheli PDF belgelerini ve ZIP/TAR arşivlerini dosyaları dışarı çıkarmadan zararlı betik, yol aşımı ve bomba riskine karşı tarar.',
        bullets: [
          'PDF içindeki gizli /JavaScript, /OpenAction, /Launch ve dış bağlantı (URI) tetikleyicilerini yakalar.',
          'ZIP/TAR kayıtlarında ../ ZipSlip dizin aşımı ve tehlikeli sembolik bağları işaretler.',
          'Arşivi açmadan sıkıştırma oranını kontrol ederek decompression bomb girişimlerini tespit eder.',
        ],
        cta: 'Belge Denetçisini Aç →',
      },
    },
  },
];
