import React, { useCallback, useEffect, useState } from 'react';
import { motion } from 'motion/react';
import { Activity, Binary, Layers, SearchCode, ShieldAlert } from 'lucide-react';
import { en } from '../../i18n/en';
import { tr } from '../../i18n/tr';
import type { Locale } from '../../i18n/types';
import type { AutopsyReport, SampleManifestEntry } from '../../lib/types';
import { analyzeBufferInWorker, analyzeFileInWorker } from '../../lib/workerClient';
import { DropZone } from '../DropZone';
import { ErrorBoundary } from '../shell/ErrorBoundary';
import { GlobalDropOverlay } from '../GlobalDropOverlay';
import { ByteMapCanvas } from './ByteMapCanvas';
import { EntropyChart } from './EntropyChart';
import { FindingsPanel } from './FindingsPanel';
import { HexViewer, type ByteSource } from './HexViewer';
import { ReportSummaryBar } from './ReportSummaryBar';
import { StringsIocPanel } from './StringsIocPanel';
import { FormatDispatcher } from './formats/FormatDispatcher';

type TabKey = 'overview' | 'format' | 'entropy' | 'strings' | 'hex';

interface Props {
  locale: Locale;
  toolPath: string;
  accept?: string;
}

export function InspectorWorkspace({ locale, toolPath, accept }: Props) {
  const dict = locale === 'tr' ? tr : en;
  const [samples, setSamples] = useState<SampleManifestEntry[]>([]);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<{ bytesRead: number; totalBytes: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<AutopsyReport | null>(null);
  const [source, setSource] = useState<ByteSource | null>(null);
  const [tab, setTab] = useState<TabKey>('overview');
  const [hexOffset, setHexOffset] = useState<number | null>(null);

  const loadSampleByName = useCallback(async (fileName: string) => {
    setBusy(true);
    setError(null);
    setProgress(null);
    try {
      const resp = await fetch(`/samples/${fileName}`);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const buf = new Uint8Array(await resp.arrayBuffer());
      const hexCopy = buf.slice();
      const res = await analyzeBufferInWorker(buf, fileName);
      setSource({ kind: 'bytes', bytes: hexCopy, size: hexCopy.length });
      setReport(res);
      setHexOffset(null);
      setTab(res.format_details ? 'format' : 'overview');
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
        const filtered = list.filter((s) => s.route === toolPath);
        setSamples(filtered);
        const param = new URLSearchParams(window.location.search).get('sample');
        if (param && filtered.some((s) => s.file_name === param)) {
          loadSampleByName(param);
        }
      })
      .catch(() => {});
  }, [toolPath, loadSampleByName]);

  const jumpToHex = useCallback((offset: number) => {
    setHexOffset(offset);
    setTab('hex');
  }, []);

  useEffect(() => {
    if (!report) return;
    const keys: TabKey[] = ['overview', 'format', 'entropy', 'strings', 'hex'];
    const onKey = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (e.metaKey || e.ctrlKey || e.altKey || tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
      const idx = Number(e.key) - 1;
      if (idx >= 0 && idx < keys.length) setTab(keys[idx]);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [report]);

  const handleFile = useCallback(async (file: File) => {
    setBusy(true);
    setError(null);
    setProgress({ bytesRead: 0, totalBytes: file.size });
    try {
      const res = await analyzeFileInWorker(file, (bytesRead, totalBytes) => {
        setProgress({ bytesRead, totalBytes });
      });
      setSource({ kind: 'file', file, size: file.size });
      setReport(res);
      setHexOffset(null);
      setTab(res.format_details ? 'format' : 'overview');
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
      setProgress(null);
    }
  }, []);

  const tabs: Array<{ key: TabKey; label: string; icon: React.ReactNode }> = report
    ? [
        { key: 'overview', label: `${dict.tabOverview} (${report.findings.length})`, icon: <ShieldAlert className="w-3.5 h-3.5" /> },
        { key: 'format', label: dict.tabFormat, icon: <Layers className="w-3.5 h-3.5" /> },
        { key: 'entropy', label: dict.tabEntropy, icon: <Activity className="w-3.5 h-3.5" /> },
        { key: 'strings', label: `${dict.tabStrings} (${report.iocs.length + report.strings.length})`, icon: <SearchCode className="w-3.5 h-3.5" /> },
        { key: 'hex', label: dict.tabHex, icon: <Binary className="w-3.5 h-3.5" /> },
      ]
    : [];

  return (
    <ErrorBoundary label="INSPECTOR WORKBENCH FAULT">
    <div className="space-y-4">
      <GlobalDropOverlay label={dict.dropAnywhere} onFile={handleFile} />

      {!report && (
        <DropZone
          prompt={dict.dropPrompt}
          hint={dict.dropHint}
          selectLabel={dict.selectFile}
          trySamplesLabel={dict.trySamples}
          analyzingLabel={dict.analyzing}
          busy={busy}
          progress={progress}
          samples={samples}
          accept={accept}
          onFile={handleFile}
          onSample={(s) => loadSampleByName(s.file_name)}
        />
      )}

      {error && (
        <div
          className="border border-[var(--sev-critical)] rounded-md px-4 py-3 text-xs font-mono"
          style={{ color: 'var(--sev-critical)', backgroundColor: 'var(--sev-critical-bg)' }}
        >
          {error}
        </div>
      )}

      {report && (
        <div className="space-y-4">
          <ReportSummaryBar
            report={report}
            dict={dict}
            onFile={handleFile}
            accept={accept}
            samples={samples}
            onSample={(s) => loadSampleByName(s.file_name)}
            busy={busy}
          />

          <div className="flex items-center gap-1 border-b border-[var(--border)] overflow-x-auto">
            {tabs.map((t) => {
              const active = tab === t.key;
              return (
                <button
                  key={t.key}
                  type="button"
                  onClick={() => setTab(t.key)}
                  className={`relative px-3 py-2 text-[13px] font-medium inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors ${
                    active ? 'text-[var(--text-primary)]' : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {t.icon}
                  <span>{t.label}</span>
                  {active && (
                    <motion.span
                      layoutId="inspector-tab-underline"
                      transition={{ type: 'spring', stiffness: 460, damping: 36 }}
                      className="absolute left-0 right-0 bottom-0 h-[2px] bg-[var(--accent)]"
                    />
                  )}
                </button>
              );
            })}
          </div>

      {tab === 'overview' && <FindingsPanel findings={report.findings} dict={dict} onJumpOffset={jumpToHex} />}
      {tab === 'format' && <FormatDispatcher kind={report.overview.detected_kind} details={report.format_details} dict={dict} onJumpOffset={jumpToHex} />}
      {tab === 'entropy' && (
        <div className="space-y-4">
          <EntropyChart entropy={report.entropy} dict={dict} onJumpOffset={jumpToHex} />
          <ByteMapCanvas source={source} onJumpOffset={jumpToHex} />
        </div>
      )}
      {tab === 'strings' && <StringsIocPanel iocs={report.iocs} strings={report.strings} dict={dict} onJumpOffset={jumpToHex} />}
      {tab === 'hex' && <HexViewer source={source} dict={dict} targetOffset={hexOffset} />}
        </div>
      )}
    </div>
    </ErrorBoundary>
  );
}
