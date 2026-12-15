import type { FileKind } from '../lib/types';
import type { Locale, ToolMeta } from './types';

export const TOOLS: ToolMeta[] = [
  {
    id: 'elf-pe-binary',
    path: '/inspect/elf-pe-binary',
    layer: 'wasm',
    shortLabel: 'ELF / PE / WASM',
    formats: 'ELF, PE/EXE, Mach-O, WASM',
    title: {
      en: 'ELF / PE / Mach-O / WASM Binary & Entropy Inspector',
      tr: 'ELF / PE / Mach-O / WASM İkili Dosya ve Entropi Denetçisi',
    },
    summary: {
      en: 'Inspect headers, NX/PIE/RELRO/Canary flags, section entropy, imports, and exports in browser memory.',
      tr: 'Başlıkları, NX/PIE/RELRO/Canary bayraklarını, section entropisini, import ve export tablolarını tarayıcıda inceler.',
    },
  },
  {
    id: 'pcap-viewer',
    path: '/inspect/pcap-viewer',
    layer: 'wasm',
    shortLabel: 'PCAP / PCAPNG',
    formats: 'PCAP, PCAPNG',
    title: {
      en: 'PCAP Network & TLS SNI / JA3 Analyzer',
      tr: 'PCAP Ağ Paketi ve TLS SNI / JA3 Çözümleyici',
    },
    summary: {
      en: 'Stream gigabyte captures locally to extract DNS queries, TLS ClientHello SNI/JA3, and top flows.',
      tr: 'Büyük paket kayıtlarını yerel akışla okuyarak DNS sorgularını, TLS SNI/JA3 ve ağ akışlarını çıkarır.',
    },
  },
  {
    id: 'sqlite-viewer',
    path: '/inspect/sqlite-viewer',
    layer: 'wasm',
    shortLabel: 'SQLite / Parquet',
    formats: 'SQLite 3, Apache Parquet',
    title: {
      en: 'Zero-Upload SQLite & Parquet Explorer',
      tr: 'Sunucusuz SQLite ve Parquet Gezgini',
    },
    summary: {
      en: 'Read B-tree schemas, sample SQLite rows, and decode Parquet Thrift footers via File.slice() range reads.',
      tr: 'File.slice() aralık okumalarıyla SQLite B-tree şemalarını, örnek satırları ve Parquet Thrift footer bilgilerini çözer.',
    },
  },
  {
    id: 'gguf-model',
    path: '/inspect/gguf-model',
    layer: 'wasm',
    shortLabel: 'GGUF / Safetensors',
    formats: 'GGUF, Safetensors',
    title: {
      en: 'GGUF & Safetensors Header / VRAM Inspector',
      tr: 'GGUF ve Safetensors Model / VRAM Hesaplayıcı',
    },
    summary: {
      en: 'Parse leading model headers without loading 40 GB weights; compute 4K/8K/32K FP16 KV-cache VRAM.',
      tr: 'Onlarca GB ağırlığı yüklemeden yalnızca model başlığını okur; 4K/8K/32K FP16 KV-cache VRAM tahmini üretir.',
    },
  },
  {
    id: 'pdf-security',
    path: '/inspect/pdf-security',
    layer: 'wasm',
    shortLabel: 'PDF / ZIP / TAR',
    formats: 'PDF, ZIP, TAR',
    title: {
      en: 'PDF Script, Metadata & Archive Security Auditor',
      tr: 'PDF Gömülü Betik ve Arşiv Güvenlik Denetçisi',
    },
    summary: {
      en: 'Detect hex-obfuscated /JavaScript, /OpenAction, URIs, ZipSlip paths, and compression bombs safely.',
      tr: 'Gizlenmiş /JavaScript, /OpenAction, URI hedeflerini, ZipSlip yollarını ve sıkıştırma bombalarını güvenle yakalar.',
    },
  },
  {
    id: 'detonate',
    path: '/sandbox/detonate',
    layer: 'sandbox',
    shortLabel: 'rsb Sandbox',
    formats: 'Python, Node.js, Shell',
    title: {
      en: 'Isolated Linux Sandbox Detonation (rust-sandbox)',
      tr: 'İzole Linux Sandbox Dinamik Otopsisi (rust-sandbox)',
    },
    summary: {
      en: 'Run untrusted scripts in rootless clone3 + Landlock + Seccomp + OverlayFS CoW and export sandbox.toml.',
      tr: 'Şüpheli betikleri rootless clone3 + Landlock + Seccomp + OverlayFS CoW içinde çalıştırıp sandbox.toml üretir.',
    },
  },
];

export function localizePath(path: string, locale: Locale): string {
  if (locale === 'tr') {
    return path === '/' ? '/tr/' : `/tr${path}`;
  }
  return path;
}

export function routeForFileKind(kind: FileKind): string {
  switch (kind) {
    case 'elf':
    case 'pe':
    case 'mach_o':
    case 'wasm':
      return '/inspect/elf-pe-binary';
    case 'pcap':
    case 'pcap_ng':
      return '/inspect/pcap-viewer';
    case 'sqlite':
    case 'parquet':
      return '/inspect/sqlite-viewer';
    case 'gguf':
    case 'safetensors':
      return '/inspect/gguf-model';
    case 'pdf':
    case 'zip':
    case 'tar':
      return '/inspect/pdf-security';
    case 'text_script':
      return '/sandbox/detonate';
    default:
      return '/inspect/elf-pe-binary';
  }
}
