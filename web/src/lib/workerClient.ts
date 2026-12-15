import type { AutopsyReport, WorkerResponse } from './types';

export type ProgressCallback = (bytesRead: number, totalBytes: number) => void;

export async function analyzeFileInWorker(
  file: File,
  onProgress?: ProgressCallback,
): Promise<AutopsyReport> {
  return runWorkerTask(
    (worker) => worker.postMessage({ type: 'analyze_file', file }),
    onProgress,
  );
}

export async function analyzeBufferInWorker(
  bytes: Uint8Array,
  fileName?: string,
): Promise<AutopsyReport> {
  return runWorkerTask((worker) =>
    worker.postMessage({ type: 'analyze_buffer', bytes, fileName }, [bytes.buffer]),
  );
}

function runWorkerTask(
  dispatch: (worker: Worker) => void,
  onProgress?: ProgressCallback,
): Promise<AutopsyReport> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL('../workers/analyzer.worker.ts', import.meta.url), {
      type: 'module',
    });

    worker.onmessage = (event: MessageEvent<WorkerResponse>) => {
      const msg = event.data;
      if (msg.type === 'progress') {
        onProgress?.(msg.bytesRead, msg.totalBytes);
      } else if (msg.type === 'result') {
        worker.terminate();
        resolve(msg.report);
      } else if (msg.type === 'error') {
        worker.terminate();
        reject(new Error(msg.message));
      }
    };

    worker.onerror = (err) => {
      worker.terminate();
      reject(new Error(err.message || 'Web Worker execution error'));
    };

    dispatch(worker);
  });
}
