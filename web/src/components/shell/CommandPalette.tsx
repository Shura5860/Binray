import React, { useEffect, useState } from 'react';
import { Command } from 'cmdk';
import { AnimatePresence, motion } from 'motion/react';
import { ToastStack } from './ToastStack';
import {
  Cpu,
  Database,
  FileCode2,
  FileWarning,
  Globe,
  Layers,
  Network,
  Search,
  SunMoon,
  Terminal,
} from 'lucide-react';
import { en } from '../../i18n/en';
import { tr } from '../../i18n/tr';
import { TOOLS, localizePath } from '../../i18n/tools';
import type { Locale, ToolId } from '../../i18n/types';

interface Props {
  locale: Locale;
  currentPath: string;
}

const ICONS: Record<ToolId, React.ReactNode> = {
  'elf-pe-binary': <Cpu className="w-3.5 h-3.5" />,
  'pcap-viewer': <Network className="w-3.5 h-3.5" />,
  'sqlite-viewer': <Database className="w-3.5 h-3.5" />,
  'gguf-model': <Layers className="w-3.5 h-3.5" />,
  'pdf-security': <FileWarning className="w-3.5 h-3.5" />,
  detonate: <Terminal className="w-3.5 h-3.5" />,
};

const QUICK_SAMPLES = [
  { file: 'sample.elf', route: '/inspect/elf-pe-binary', label: 'sample.elf (ELF x86_64)' },
  { file: 'sample-capture.pcap', route: '/inspect/pcap-viewer', label: 'sample-capture.pcap (DNS + TLS SNI)' },
  { file: 'sample.sqlite', route: '/inspect/sqlite-viewer', label: 'sample.sqlite (SQLite Schema)' },
  { file: 'sample-llama3.gguf', route: '/inspect/gguf-model', label: 'sample-llama3.gguf (GGUF VRAM)' },
  { file: 'sample-audit.pdf', route: '/inspect/pdf-security', label: 'sample-audit.pdf (PDF JS Audit)' },
];

export function CommandPalette({ locale, currentPath }: Props) {
  const dict = locale === 'tr' ? tr : en;
  const [open, setOpen] = useState(false);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setOpen((v) => !v);
      } else if (e.key === 'Escape') {
        setOpen(false);
      }
    };
    const onCustom = () => setOpen(true);
    window.addEventListener('keydown', onKey);
    window.addEventListener('binray:open-cmdk', onCustom);
    return () => {
      window.removeEventListener('keydown', onKey);
      window.removeEventListener('binray:open-cmdk', onCustom);
    };
  }, []);

  function navigate(href: string) {
    setOpen(false);
    window.location.href = href;
  }

  return (
    <>
      <ToastStack />

      <AnimatePresence>
        {open && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.14 }}
            onClick={() => setOpen(false)}
            className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex items-start justify-center pt-[14vh] px-4"
          >
            <motion.div
              initial={{ opacity: 0, scale: 0.97, y: -8 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.97, y: -8 }}
              transition={{ type: 'spring', stiffness: 420, damping: 32 }}
              onClick={(e) => e.stopPropagation()}
              className="w-full max-w-xl rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] shadow-2xl overflow-hidden"
            >
              <Command label="Binray Command Menu">
                <div className="flex items-center gap-2.5 px-3.5 border-b border-[var(--border)]">
                  <Search className="w-4 h-4 text-[var(--text-muted)] shrink-0" />
                  <Command.Input
                    autoFocus
                    placeholder={dict.cmdkPlaceholder}
                    className="w-full py-3 text-[13px] bg-transparent text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none"
                  />
                  <kbd className="px-1.5 py-0.5 text-[10px] font-mono rounded border border-[var(--border)] text-[var(--text-muted)]">
                    ESC
                  </kbd>
                </div>

                <Command.List className="max-h-80 overflow-y-auto p-2 space-y-2 text-[13px]">
                  <Command.Empty className="py-6 text-center text-[var(--text-muted)]">
                    {dict.cmdkEmpty}
                  </Command.Empty>

                  <Command.Group heading={dict.cmdkModules} className="[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1 [&_[cmdk-group-heading]]:text-[11px] [&_[cmdk-group-heading]]:font-medium [&_[cmdk-group-heading]]:text-[var(--text-muted)]">
                    {TOOLS.map((t) => (
                      <Command.Item
                        key={t.id}
                        value={`${t.title[locale]} ${t.formats} ${t.shortLabel}`}
                        onSelect={() => navigate(localizePath(t.path, locale))}
                        className="flex items-center justify-between gap-2 px-2.5 py-2 rounded-md cursor-pointer text-[var(--text-primary)]"
                      >
                        <span className="flex items-center gap-2.5">
                          <span className="text-[var(--accent)]">{ICONS[t.id]}</span>
                          <span>{t.title[locale]}</span>
                        </span>
                        <span className="text-[11px] font-mono text-[var(--text-muted)]">{t.shortLabel}</span>
                      </Command.Item>
                    ))}
                  </Command.Group>

                  <Command.Group heading={dict.cmdkSamples} className="[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1 [&_[cmdk-group-heading]]:text-[11px] [&_[cmdk-group-heading]]:font-medium [&_[cmdk-group-heading]]:text-[var(--text-muted)]">
                    {QUICK_SAMPLES.map((s) => (
                      <Command.Item
                        key={s.file}
                        value={`${s.file} ${s.label}`}
                        onSelect={() => navigate(`${localizePath(s.route, locale)}?sample=${encodeURIComponent(s.file)}`)}
                        className="flex items-center gap-2.5 px-2.5 py-2 rounded-md cursor-pointer font-mono text-xs text-[var(--text-secondary)]"
                      >
                        <FileCode2 className="w-3.5 h-3.5 text-[var(--sev-low)]" />
                        <span>{s.label}</span>
                      </Command.Item>
                    ))}
                  </Command.Group>

                  <Command.Group heading={dict.cmdkActions} className="[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1 [&_[cmdk-group-heading]]:text-[11px] [&_[cmdk-group-heading]]:font-medium [&_[cmdk-group-heading]]:text-[var(--text-muted)]">
                    <Command.Item
                      onSelect={() => {
                        document.querySelector<HTMLElement>('[data-theme-toggle]')?.click();
                        setOpen(false);
                      }}
                      className="flex items-center gap-2.5 px-2.5 py-2 rounded-md cursor-pointer text-[var(--text-secondary)]"
                    >
                      <SunMoon className="w-3.5 h-3.5" />
                      <span>{dict.cmdkToggleTheme}</span>
                    </Command.Item>
                    <Command.Item
                      onSelect={() => navigate(localizePath(currentPath, locale === 'en' ? 'tr' : 'en'))}
                      className="flex items-center gap-2.5 px-2.5 py-2 rounded-md cursor-pointer text-[var(--text-secondary)]"
                    >
                      <Globe className="w-3.5 h-3.5" />
                      <span>{dict.cmdkSwitchLang}</span>
                    </Command.Item>
                  </Command.Group>
                </Command.List>
              </Command>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>
    </>
  );
}
