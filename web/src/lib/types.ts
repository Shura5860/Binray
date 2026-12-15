export type FileKind =
  | 'elf'
  | 'pe'
  | 'mach_o'
  | 'wasm'
  | 'pdf'
  | 'zip'
  | 'tar'
  | 'pcap'
  | 'pcap_ng'
  | 'sqlite'
  | 'gguf'
  | 'safetensors'
  | 'parquet'
  | 'text_script'
  | 'unknown';

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface Finding {
  id: string;
  category: string;
  severity: Severity;
  title: string;
  detail: string;
  offset?: number;
  evidence?: string;
}

export interface Ioc {
  kind: 'url' | 'ipv4' | 'email' | 'suspicious_indicator';
  value: string;
  offset: number;
}

export interface ExtractedString {
  offset: number;
  value: string;
  encoding: 'ascii' | 'utf16_le';
}

export interface EntropyWindow {
  offset: number;
  length: number;
  entropy: number;
}

export interface EntropyReport {
  overall: number;
  window_size: number;
  windows: EntropyWindow[];
  high_entropy_windows: number;
}

export interface FileOverview {
  file_name?: string;
  size: number;
  sha256: string;
  detected_kind: FileKind;
}

export interface AutopsyReport {
  schema_version: number;
  overview: FileOverview;
  entropy: EntropyReport;
  strings: ExtractedString[];
  iocs: Ioc[];
  findings: Finding[];
  format_details: Record<string, unknown> | null;
}

export interface SampleManifestEntry {
  file_name: string;
  route: string;
  expected_kind: FileKind;
  title: string;
  description: string;
  size_bytes: number;
  sha256: string;
}

export type WorkerResponse =
  | { type: 'progress'; bytesRead: number; totalBytes: number }
  | { type: 'result'; report: AutopsyReport }
  | { type: 'error'; message: string };
