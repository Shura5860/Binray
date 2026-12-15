/// <reference lib="webworker" />
import type { AutopsyReport } from '../lib/types';
import initWasm, { StreamingSession, analyze_bytes } from '../wasm/binray_wasm';

const CHUNK_SIZE = 4 * 1024 * 1024;
const MAX_FILE_BYTES = 512 * 1024 * 1024;
let readyPromise: Promise<void> | null = null;

function ensureWasmReady(): Promise<void> {
  if (!readyPromise) {
    readyPromise = initWasm({ module_or_path: '/wasm/binray_wasm_bg.wasm' }).then(() => undefined);
  }
  return readyPromise;
}

type WorkerInbound =
  | { type: 'analyze_file'; file: File }
  | { type: 'analyze_buffer'; bytes: Uint8Array; fileName?: string };

self.onmessage = async (event: MessageEvent<WorkerInbound>) => {
  const msg = event.data;
  try {
    await ensureWasmReady();

    if (msg.type === 'analyze_buffer') {
      const report = analyze_bytes(msg.bytes, msg.fileName ?? null) as AutopsyReport;
      self.postMessage({ type: 'result', report });
      return;
    }

    const { file } = msg;
    if (file.size > MAX_FILE_BYTES) {
      throw new Error(`File exceeds 512 MiB browser analysis limit (${Math.round(file.size / (1024 * 1024))} MiB).`);
    }
    const reader = new FileReaderSync();
    const session = new StreamingSession(file.name, file.size);

    try {
      let offset = 0;
      while (offset < file.size) {
        const end = Math.min(offset + CHUNK_SIZE, file.size);
        const ab = reader.readAsArrayBuffer(file.slice(offset, end));
        session.feed(new Uint8Array(ab));
        offset = end;
        self.postMessage({ type: 'progress', bytesRead: offset, totalBytes: file.size });
      }

      const report = session.finish_with_reader((readOffset: number, len: number) => {
        const sliceEnd = Math.min(readOffset + len, file.size);
        if (readOffset >= file.size || len <= 0) {
          return new Uint8Array(0);
        }
        const ab = reader.readAsArrayBuffer(file.slice(readOffset, sliceEnd));
        return new Uint8Array(ab);
      }) as AutopsyReport;

      self.postMessage({ type: 'result', report });
    } finally {
      session.free();
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    self.postMessage({ type: 'error', message });
  }
};
