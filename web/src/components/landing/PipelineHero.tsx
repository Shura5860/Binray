import React, { useCallback, useEffect, useState } from 'react';
import { en } from '../../i18n/en';
import { tr } from '../../i18n/tr';
import { localizePath, routeForFileKind } from '../../i18n/tools';
import type { Locale } from '../../i18n/types';
import type { AutopsyReport, SampleManifestEntry } from '../../lib/types';
import { analyzeBufferInWorker, analyzeFileInWorker } from '../../lib/workerClient';
import { ErrorBoundary } from '../shell/ErrorBoundary';
import { GlobalDropOverlay } from '../GlobalDropOverlay';
import { PipelineChamber } from './PipelineChamber';
import { PipelineTelemetry } from './PipelineTelemetry';

const FEATURED_SAMPLES = ['sample.elf', 'sample-capture.pcap', 'sample-llama3.gguf'];

export function PipelineHero({ locale }: { locale: Locale }) {
  const dict = locale === 'tr' ? tr : en;
  const [samples, setSamples] = useState<SampleManifestEntry[]>([]);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<{ bytesRead: number; totalBytes: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<AutopsyReport | null>(null);
  const [previewBytes, setPreviewBytes] = useState<Uint8Array | null>(null);
  const [activeFile, setActiveFile] = useState<string>('sample.elf');

  const runSampleByName = useCallback(async (fileName: string) => {
    setBusy(true);
    setError(null);
    setProgress(null);
    setActiveFile(fileName);
    try {
      const resp = await fetch(`/samples/${fileName}`);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const buf = new Uint8Array(await resp.arrayBuffer());
      const copy = buf.slice();
      const res = await analyzeBufferInWorker(buf, fileName);
      setPreviewBytes(copy);
      setReport(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    fetch('/samples/manifest.json')
      .then((r) => (r.ok ? r.json() : []))
      .then((list: SampleManifestEntry[]) => {
        const order = new Map(FEATURED_SAMPLES.map((n, i) => [n, i]));
        setSamples(
          list
            .filter((s) => order.has(s.file_name))
            .sort((a, b) => (order.get(a.file_name) ?? 99) - (order.get(b.file_name) ?? 99))
        );
      })
      .catch(() => {});
    runSampleByName('sample.elf');
  }, [runSampleByName]);

  const handleFile = useCallback(async (file: File) => {
    setBusy(true);
    setError(null);
    setProgress({ bytesRead: 0, totalBytes: file.size });
    setActiveFile(file.name);
    try {
      const head = new Uint8Array(await file.slice(0, 65536).arrayBuffer());
      const res = await analyzeFileInWorker(file, (bytesRead, totalBytes) => {
        setProgress({ bytesRead, totalBytes });
      });
      setPreviewBytes(head);
      setReport(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
      setProgress(null);
    }
  }, []);

  const inspectorHref = report
    ? localizePath(
        `${routeForFileKind(report.overview.detected_kind)}${
          samples.some((s) => s.file_name === activeFile) ? `?sample=${encodeURIComponent(activeFile)}` : ''
        }`,
        locale
      )
    : localizePath('/inspect/elf-pe-binary', locale);

  const dropLabel = locale === 'tr' ? 'OTOPSİ İÇİN DOSYAYI BURAYA BIRAKIN' : 'DROP FILE HERE TO INITIATE AUTOPSY';
  const inspectLabel = locale === 'tr' ? 'İNCELE' : 'INSPECT';

  return (
    <ErrorBoundary label="PIPELINE HARDWARE FAULT">
    <section id="engine" className="pt-32 pb-12 px-4 sm:px-8 max-w-[1380px] mx-auto overflow-x-clip">
      <GlobalDropOverlay label={dict.dropAnywhere} onFile={handleFile} />

      <div className="text-center font-mono text-[10px] sm:text-[11px] tracking-[0.26em] uppercase text-[var(--text-secondary)] mb-2">
        {locale === 'tr' ? 'KATMAN 1: YEREL WASM (SIFIR YÜKLEME) · KATMAN 2: İZOLE SANDBOX' : 'LAYER 1: LOCAL WASM (ZERO-UPLOAD) · LAYER 2: ISOLATED SANDBOX'}
      </div>

      <h1 className="font-display font-normal uppercase text-center select-none text-[var(--text-primary)] leading-[0.82] tracking-[0.01em] text-[clamp(2.55rem,12.4vw,12.2rem)] whitespace-nowrap">
        BINRAY / AUTOPSY
      </h1>

      {/* Desktop: Photorealistic hardware render with unit labels seated flush on top bezels */}
      <div className="hidden md:block relative z-10 -mt-1 lg:-mt-2 max-w-[1260px] mx-auto">
        <div className="relative w-full aspect-[1344/256]">
          <picture>
            <source srcSet="/images/pipeline-apparatus.webp" type="image/webp" />
            <img src="/images/pipeline-apparatus.png" width={1344} height={256} fetchPriority="high" decoding="async" alt="Binray 3-stage local inspection hardware pipeline" className="w-full h-full object-contain select-none pointer-events-none" />
          </picture>

          <div className="pointer-events-none absolute top-[6.5%] left-[16%] -translate-x-1/2 chassis-plate px-3 py-0.5 inline-flex items-center gap-2 font-mono text-[8.5px] lg:text-[9.5px] tracking-[0.12em] uppercase text-[#EDEAE4] whitespace-nowrap antialiased">
            <span className="w-1 h-1 rounded-full bg-[#4c4c49] shadow-[inset_0_1px_0_rgba(0,0,0,0.8)]" />
            <span>{locale === 'tr' ? 'YEREL DİSK / DOSYA [0-YÜKLEME]' : 'LOCAL DISK / USER FILE [0-UPLOAD]'}</span>
            <span className="w-1 h-1 rounded-full bg-[#4c4c49] shadow-[inset_0_1px_0_rgba(0,0,0,0.8)]" />
          </div>
          <div className="pointer-events-none absolute top-[21%] left-[32.5%] -translate-x-1/2 font-mono text-[8.5px] lg:text-[9px] text-[var(--text-muted)] whitespace-nowrap antialiased">
            {locale === 'tr' ? 'WASM32 Yerel Yürütme' : 'WASM32 Local Execution'}
          </div>
          <div className="pointer-events-none absolute top-[6.5%] left-[50%] -translate-x-1/2 chassis-plate px-3 py-0.5 inline-flex items-center gap-2 font-mono text-[8.5px] lg:text-[9.5px] tracking-[0.12em] uppercase text-[#EDEAE4] whitespace-nowrap antialiased">
            <span className="w-1 h-1 rounded-full bg-[#4c4c49] shadow-[inset_0_1px_0_rgba(0,0,0,0.8)]" />
            <span>{locale === 'tr' ? 'WASM32 / İZOLE ÇÖZÜMLEYİCİ' : 'WASM32 / SANDBOXED PARSER'}</span>
            <span className="w-1 h-1 rounded-full bg-[#4c4c49] shadow-[inset_0_1px_0_rgba(0,0,0,0.8)]" />
          </div>
          <div className="pointer-events-none absolute top-[21%] left-[67.5%] -translate-x-1/2 font-mono text-[8.5px] lg:text-[9px] text-[var(--text-muted)] whitespace-nowrap antialiased">
            {locale === 'tr' ? 'Canlı Otopsi Akışı' : 'Live Forensic Stream'}
          </div>
          <div className="pointer-events-none absolute top-[6.5%] left-[83.7%] -translate-x-1/2 chassis-plate px-3 py-0.5 inline-flex items-center gap-2 font-mono text-[8.5px] lg:text-[9.5px] tracking-[0.12em] uppercase text-[#EDEAE4] whitespace-nowrap antialiased">
            <span className="w-1 h-1 rounded-full bg-[#4c4c49] shadow-[inset_0_1px_0_rgba(0,0,0,0.8)]" />
            <span>{locale === 'tr' ? 'OTOPSİ HATTI / CANLI TELEMETRİ' : 'AUTOPSY PIPELINE / LIVE TELEMETRY'}</span>
            <span className="w-1 h-1 rounded-full bg-[#4c4c49] shadow-[inset_0_1px_0_rgba(0,0,0,0.8)]" />
          </div>

          {/* Left dock active filename readout & sub-note */}
          <div className="pointer-events-none absolute bottom-[-14px] left-[16%] -translate-x-1/2 font-mono text-[9.5px] text-[var(--text-muted)] whitespace-nowrap antialiased">
            {locale === 'tr' ? 'Katman 1: yerel · buluta veri gönderilmez' : 'Layer 1: local · zero cloud upload'} ·{' '}
            <span className="text-[var(--copper)]">{activeFile}</span>
          </div>

          {/* Center Glass Chamber Interactive Drop Target */}
          <div className="absolute left-[41.2%] w-[17.6%] top-[20%] h-[58%] overflow-hidden">
            <PipelineChamber
              label={dropLabel}
              analyzingLabel={dict.analyzing}
              busy={busy}
              progress={progress}
              previewBytes={previewBytes}
              onFile={handleFile}
            />
          </div>

          {/* Right OLED Live Telemetry Overlay */}
          <div className="absolute left-[77.2%] w-[13.0%] top-[25%] h-[49%] overflow-hidden">
            <PipelineTelemetry
              locale={locale}
              report={report}
              previewBytes={previewBytes}
              inspectorHref={inspectorHref}
              analyzingLabel={dict.analyzing}
              inspectLabel={inspectLabel}
            />
          </div>
        </div>
      </div>

      {/* Mobile: Clean responsive fallback */}
      <div className="md:hidden relative z-10 mt-4 space-y-3">
        <PipelineChamber
          compact
          label={dropLabel}
          analyzingLabel={dict.analyzing}
          busy={busy}
          progress={progress}
          previewBytes={previewBytes}
          onFile={handleFile}
        />
        <PipelineTelemetry
          compact
          locale={locale}
          report={report}
          previewBytes={previewBytes}
          inspectorHref={inspectorHref}
          analyzingLabel={dict.analyzing}
          inspectLabel={inspectLabel}
        />
      </div>

      {/* Stamped Specimen Triggers */}
      <div className="mt-10 flex flex-wrap items-center justify-center gap-2.5 font-mono text-[11px]">
        {(samples.length > 0 ? samples.map((s) => s.file_name) : FEATURED_SAMPLES).map((name) => {
          const active = activeFile === name;
          return (
            <button
              key={name}
              type="button"
              disabled={busy}
              onClick={() => runSampleByName(name)}
              className={`px-2.5 py-1 border cursor-pointer transition-colors disabled:opacity-50 ${
                active
                  ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]'
                  : 'border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:border-[var(--copper)] hover:text-[var(--copper)]'
              }`}
            >
              [{name}]
            </button>
          );
        })}
      </div>

      {error && (
        <div className="mt-4 max-w-2xl mx-auto border border-[var(--sev-critical)] px-4 py-2 text-xs font-mono" style={{ color: 'var(--sev-critical)', backgroundColor: 'var(--sev-critical-bg)' }}>
          {error}
        </div>
      )}
    </section>
    </ErrorBoundary>
  );
}
