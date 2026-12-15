import React, { useMemo, useState } from 'react';
import { Copy } from 'lucide-react';
import { copyText, emitToast } from '../../lib/toastBus';

interface Props {
  offset: number;
  bytes: Uint8Array;
}

export function DataInspectorPanel({ offset, bytes }: Props) {
  const [littleEndian, setLittleEndian] = useState(true);

  const rows = useMemo(() => {
    if (bytes.length === 0) return [];
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const u8 = view.getUint8(0);
    const i8 = view.getInt8(0);
    const asciiChar = u8 >= 32 && u8 <= 126 ? `'${String.fromCharCode(u8)}'` : '.';
    const utf8 = new TextDecoder().decode(bytes.slice(0, Math.min(4, bytes.length))).replace(/[\x00-\x1f]/g, '·');

    const items: Array<{ label: string; value: string }> = [
      { label: 'Offset', value: `0x${offset.toString(16).toUpperCase()} (${offset})` },
      { label: 'uint8 / int8', value: `${u8} / ${i8}` },
      { label: 'binary (8b)', value: u8.toString(2).padStart(8, '0') },
      { label: 'ASCII / UTF-8', value: `${asciiChar} · "${utf8}"` },
    ];

    if (bytes.length >= 2) {
      items.push({
        label: `uint16 / int16 (${littleEndian ? 'LE' : 'BE'})`,
        value: `${view.getUint16(0, littleEndian)} / ${view.getInt16(0, littleEndian)}`,
      });
    }
    if (bytes.length >= 4) {
      items.push({
        label: `uint32 / int32 (${littleEndian ? 'LE' : 'BE'})`,
        value: `${view.getUint32(0, littleEndian)} / ${view.getInt32(0, littleEndian)}`,
      });
      items.push({
        label: `float32 (${littleEndian ? 'LE' : 'BE'})`,
        value: view.getFloat32(0, littleEndian).toPrecision(6),
      });
      items.push({
        label: 'IPv4 (4B)',
        value: `${bytes[0]}.${bytes[1]}.${bytes[2]}.${bytes[3]}`,
      });
    }
    return items;
  }, [offset, bytes, littleEndian]);

  return (
    <div className="h-full flex flex-col bg-[var(--bg-surface)]">
      <div className="px-3 py-2 border-b border-[var(--border)] bg-[var(--bg-subtle)] flex items-center justify-between gap-2 text-xs font-mono">
        <span className="font-semibold text-[var(--text-primary)]">DATA INSPECTOR</span>
        <div className="inline-flex rounded border border-[var(--border)] overflow-hidden text-[10px]">
          <button
            type="button"
            onClick={() => setLittleEndian(true)}
            className={`px-2 py-0.5 cursor-pointer ${
              littleEndian ? 'bg-[var(--accent)] text-[var(--accent-fg)]' : 'bg-[var(--bg-surface)] text-[var(--text-secondary)]'
            }`}
          >
            LE
          </button>
          <button
            type="button"
            onClick={() => setLittleEndian(false)}
            className={`px-2 py-0.5 cursor-pointer ${
              !littleEndian ? 'bg-[var(--accent)] text-[var(--accent-fg)]' : 'bg-[var(--bg-surface)] text-[var(--text-secondary)]'
            }`}
          >
            BE
          </button>
        </div>
      </div>

      <div className="flex-1 overflow-y-auto divide-y divide-[var(--border-subtle)] text-xs font-mono">
        {rows.map((r) => (
          <button
            key={r.label}
            type="button"
            onClick={async () => {
              await copyText(r.value);
              emitToast(`${r.label}: ${r.value}`);
            }}
            className="w-full px-3 py-2 flex items-center justify-between gap-2 text-left hover:bg-[var(--bg-subtle)] transition-colors group cursor-pointer"
          >
            <div className="min-w-0">
              <div className="text-[10px] text-[var(--text-muted)]">{r.label}</div>
              <div className="text-[var(--text-primary)] truncate">{r.value}</div>
            </div>
            <Copy className="w-3 h-3 text-[var(--text-muted)] opacity-0 group-hover:opacity-100 shrink-0" />
          </button>
        ))}
      </div>
    </div>
  );
}
