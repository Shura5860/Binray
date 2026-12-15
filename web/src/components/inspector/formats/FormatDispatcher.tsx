import React from 'react';
import type { FileKind } from '../../../lib/types';
import type { UiDictionary } from '../../../i18n/types';
import { BinaryFormatView } from './BinaryFormatView';
import { NetFormatView } from './NetFormatView';
import { DataFormatView } from './DataFormatView';
import { ModelFormatView } from './ModelFormatView';
import { DocFormatView } from './DocFormatView';

interface Props {
  kind: FileKind;
  details: Record<string, unknown> | null;
  dict: UiDictionary;
  onJumpOffset?: (offset: number) => void;
}

const DETAIL_KEY_BY_KIND: Partial<Record<FileKind, string>> = {
  elf: 'elf',
  pe: 'pe',
  mach_o: 'macho',
  wasm: 'wasm',
  pcap: 'pcap',
  pcap_ng: 'pcapng',
  sqlite: 'sqlite',
  parquet: 'parquet',
  gguf: 'gguf',
  safetensors: 'safetensors',
  pdf: 'pdf',
  zip: 'zip',
  tar: 'tar',
};

function unwrapPayload(kind: FileKind, details: Record<string, unknown>): Record<string, unknown> {
  const key = DETAIL_KEY_BY_KIND[kind];
  if (key) {
    const inner = details[key];
    if (inner && typeof inner === 'object' && !Array.isArray(inner)) {
      return inner as Record<string, unknown>;
    }
  }
  const values = Object.values(details);
  if (values.length === 1 && values[0] && typeof values[0] === 'object' && !Array.isArray(values[0])) {
    return values[0] as Record<string, unknown>;
  }
  return details;
}

export function FormatDispatcher({ kind, details, dict, onJumpOffset }: Props) {
  if (!details) {
    return (
      <div className="lab-panel rounded px-3 py-4 text-xs text-[var(--text-muted)]">
        {dict.noFormatDetails}
      </div>
    );
  }

  const payload = unwrapPayload(kind, details);

  switch (kind) {
    case 'elf':
    case 'pe':
    case 'mach_o':
    case 'wasm':
      return <BinaryFormatView details={payload} onJumpOffset={onJumpOffset} />;
    case 'pcap':
    case 'pcap_ng':
      return <NetFormatView details={payload} />;
    case 'sqlite':
    case 'parquet':
      return <DataFormatView kind={kind} details={payload} />;
    case 'gguf':
    case 'safetensors':
      return <ModelFormatView details={payload} />;
    case 'pdf':
    case 'zip':
    case 'tar':
      return <DocFormatView kind={kind} details={payload} />;
    default:
      return (
        <pre className="lab-panel rounded p-3 text-xs font-mono overflow-x-auto">
          {JSON.stringify(payload, null, 2)}
        </pre>
      );
  }
}
