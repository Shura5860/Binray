import type { Locale, ToolId } from './types';

export type InspectSlug = Exclude<ToolId, 'detonate'>;

export interface ToolDoc {
  accept: string;
  capabilities: Record<Locale, string[]>;
  specs: Record<Locale, Array<{ label: string; value: string }>>;
}

export const INSPECT_SLUGS: InspectSlug[] = [
  'elf-pe-binary',
  'pcap-viewer',
  'sqlite-viewer',
  'gguf-model',
  'pdf-security',
];

export const TOOL_DOCS: Record<InspectSlug, ToolDoc> = {
  'elf-pe-binary': {
    accept: '.elf,.exe,.dll,.sys,.so,.dylib,.wasm,.bin',
    capabilities: {
      en: [
        'Parses ELF, PE/COFF, Mach-O, and WebAssembly headers directly inside a dedicated Web Worker via goblin and wasmparser.',
        'Evaluates hardening posture: NX/DEP, PIE/ASLR, RELRO, stack canary symbols, RWX sections, and per-section Shannon entropy.',
        'Streams arbitrarily large binaries for SHA-256, 4 KB entropy windows, ASCII/UTF-16 strings, and network IOCs; full header parsing caps at 64 MB.',
      ],
      tr: [
        'ELF, PE/COFF, Mach-O ve WebAssembly başlıklarını goblin ve wasmparser ile doğrudan yerel Web Worker içinde ayrıştırır.',
        'Güvenlik sertleştirmelerini denetler: NX/DEP, PIE/ASLR, RELRO, yığın kanaryası, RWX bölümleri ve bölüm bazlı Shannon entropisi.',
        'Büyük ikili dosyalarda SHA-256, 4 KB entropi pencereleri, ASCII/UTF-16 metin ve ağ IOC taramasını akışla yapar; tam başlık ayrıştırma sınırı 64 MB’dır.',
      ],
    },
    specs: {
      en: [
        { label: 'Containers', value: 'ELF32/64, PE32/PE32+, Mach-O, WASM' },
        { label: 'Full parse cap', value: '64 MB (streaming hash/entropy unlimited)' },
        { label: 'Entropy window', value: '4,096 bytes / bin, alert ≥ 7.20 bits/B' },
      ],
      tr: [
        { label: 'Biçimler', value: 'ELF32/64, PE32/PE32+, Mach-O, WASM' },
        { label: 'Tam ayrıştırma sınırı', value: '64 MB (akış hash/entropi sınırsız)' },
        { label: 'Entropi penceresi', value: '4.096 bayt / aralık, eşik ≥ 7,20 bit/B' },
      ],
    },
  },
  'pcap-viewer': {
    accept: '.pcap,.pcapng,.cap',
    capabilities: {
      en: [
        'Decodes libpcap and PCAPNG captures with Ethernet, Linux SLL, and Raw IP link layers completely offline.',
        'Extracts DNS query/response pairs, TLS ClientHello SNI hostnames, TLS version, and JA3 fingerprints.',
        'Aggregates protocol distribution and top L4 flows by packet and byte volume.',
      ],
      tr: [
        'libpcap ve PCAPNG kayıtlarını Ethernet, Linux SLL ve Raw IP katmanlarıyla tamamen çevrimdışı çözümler.',
        'DNS sorgu/yanıt kayıtlarını, TLS ClientHello SNI alan adlarını, TLS sürümünü ve JA3 parmak izlerini çıkarır.',
        'Protokol dağılımını ve paket/bayt hacmine göre en yoğun L4 ağ akışlarını listeler.',
      ],
    },
    specs: {
      en: [
        { label: 'Capture formats', value: 'PCAP (classic), PCAPNG' },
        { label: 'Deep inspection', value: 'DNS A/AAAA/TXT/CNAME, TLS SNI & JA3' },
        { label: 'Link types', value: 'Ethernet, Raw IP, Linux SLL' },
      ],
      tr: [
        { label: 'Kayıt biçimleri', value: 'PCAP (klasik), PCAPNG' },
        { label: 'Derin inceleme', value: 'DNS A/AAAA/TXT/CNAME, TLS SNI ve JA3' },
        { label: 'Bağlantı katmanı', value: 'Ethernet, Raw IP, Linux SLL' },
      ],
    },
  },
  'sqlite-viewer': {
    accept: '.sqlite,.sqlite3,.db,.parquet',
    capabilities: {
      en: [
        'Reads SQLite3 database headers, page size, text encoding, sqlite_schema DDL entries, and sample rows from the first table.',
        'Parses Apache Parquet footer metadata including row count, writer string, physical column types, and row groups.',
        'Zero server upload: sensitive analytics dumps and local app databases stay on disk and in browser memory.',
      ],
      tr: [
        'SQLite3 başlığını, sayfa boyutunu, metin kodlamasını, sqlite_schema DDL kayıtlarını ve ilk tablodan örnek satırları okur.',
        'Apache Parquet altbilgisinden satır sayısını, üretici bilgisini, sütun fiziksel tiplerini ve satır gruplarını çıkarır.',
        'Sunucuya yükleme yapmaz: hassas veri dökümleri ve yerel uygulama veri tabanları tarayıcı belleğinden çıkmaz.',
      ],
    },
    specs: {
      en: [
        { label: 'Formats', value: 'SQLite 3 (.sqlite, .db), Apache Parquet' },
        { label: 'SQLite preview', value: 'Schema DDL + sample rows from first table' },
        { label: 'Parquet metadata', value: 'Columns, repetition, row-group byte sizes' },
      ],
      tr: [
        { label: 'Biçimler', value: 'SQLite 3 (.sqlite, .db), Apache Parquet' },
        { label: 'SQLite önizleme', value: 'Şema DDL + ilk tablodan örnek satırlar' },
        { label: 'Parquet üstverisi', value: 'Sütunlar, tekrar tipi, satır grubu boyutları' },
      ],
    },
  },
  'gguf-model': {
    accept: '.gguf,.safetensors',
    capabilities: {
      en: [
        'Inspects GGUF v2/v3 and Safetensors headers without downloading or loading full multi-gigabyte weight tensors into RAM.',
        'Calculates total parameter count, quantization dtype breakdown, tensor shapes, and estimated VRAM footprint across context sizes.',
        'Flags suspicious tokenizer/template metadata or malformed header dimensions.',
      ],
      tr: [
        'GGUF v2/v3 ve Safetensors başlıklarını çok GB’lık ağırlık tensörlerini belleğe yüklemeden inceler.',
        'Toplam parametre sayısını, nicemleme (dtype) dağılımını, tensör boyutlarını ve bağlam uzunluğuna göre tahmini VRAM ihtiyacını hesaplar.',
        'Şüpheli tokenizer/şablon üstverilerini ve tutarsız başlık boyutlarını işaretler.',
      ],
    },
    specs: {
      en: [
        { label: 'Model formats', value: 'GGUF (v2/v3), Safetensors JSON header' },
        { label: 'VRAM projection', value: 'Weights + KV cache + runtime overhead' },
        { label: 'Tensor table', value: 'Name, dtype, shape, element & byte count' },
      ],
      tr: [
        { label: 'Model biçimleri', value: 'GGUF (v2/v3), Safetensors JSON başlığı' },
        { label: 'VRAM hesabı', value: 'Ağırlıklar + KV önbellek + çalışma payı' },
        { label: 'Tensör tablosu', value: 'Ad, dtype, boyut, eleman ve bayt sayısı' },
      ],
    },
  },
  'pdf-security': {
    accept: '.pdf,.zip,.tar,.tgz',
    capabilities: {
      en: [
        'Audits PDF documents for /JavaScript, /OpenAction, /Launch, /EmbeddedFile, /RichMedia, XFA forms, incremental updates, and embedded URIs.',
        'Lists ZIP and TAR archive entries with compressed/uncompressed sizes, encryption flags, path traversal checks, and zip-bomb ratio detection.',
        'Runs entirely client-side so confidential invoices, contracts, and mail attachments are never uploaded.',
      ],
      tr: [
        'PDF belgelerinde /JavaScript, /OpenAction, /Launch, /EmbeddedFile, /RichMedia, XFA, artımlı güncelleme ve gömülü URI taraması yapar.',
        'ZIP ve TAR arşiv içeriklerini sıkıştırılmış/açık boyut, şifreleme durumu, yol geçişi (traversal) ve zip-bomb oranıyla denetler.',
        'Tamamen istemci tarafında çalışır; gizli fatura, sözleşme ve ekler sunucuya gönderilmez.',
      ],
    },
    specs: {
      en: [
        { label: 'Formats', value: 'PDF 1.x/2.0, ZIP, POSIX/USTAR TAR' },
        { label: 'PDF indicators', value: 'Active scripts, actions, URIs, encryption' },
        { label: 'Archive guards', value: 'Compression ratio & traversal checks' },
      ],
      tr: [
        { label: 'Biçimler', value: 'PDF 1.x/2.0, ZIP, POSIX/USTAR TAR' },
        { label: 'PDF göstergeleri', value: 'Etkin betikler, eylemler, URI ve şifreleme' },
        { label: 'Arşiv koruması', value: 'Sıkıştırma oranı ve yol geçişi kontrolü' },
      ],
    },
  },
};
