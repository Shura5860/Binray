import React, { useEffect, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import { AlertCircle, CheckCircle2, X } from 'lucide-react';

interface ToastItem {
  id: number;
  message: string;
  kind: 'success' | 'error';
}

export function ToastStack() {
  const [items, setItems] = useState<ToastItem[]>([]);

  useEffect(() => {
    let seq = 1;
    const onToast = (e: Event) => {
      const detail = (e as CustomEvent<{ message?: string; kind?: 'success' | 'error' }>).detail;
      if (!detail?.message) return;
      const id = seq++;
      const kind = detail.kind === 'error' ? 'error' : 'success';
      setItems((prev) => [...prev.slice(-3), { id, message: detail.message!, kind }]);
      window.setTimeout(() => {
        setItems((prev) => prev.filter((item) => item.id !== id));
      }, 5000);
    };
    window.addEventListener('binray:toast', onToast);
    return () => window.removeEventListener('binray:toast', onToast);
  }, []);

  return (
    <section
      aria-label="Notifications"
      aria-live="polite"
      className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 pointer-events-none max-w-sm"
    >
      <AnimatePresence>
        {items.map((item) => (
          <motion.div
            key={item.id}
            role="status"
            initial={{ opacity: 0, y: 12, scale: 0.96 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 8, scale: 0.96 }}
            transition={{ type: 'spring', stiffness: 420, damping: 30 }}
            className="pointer-events-auto flex items-center gap-2.5 px-3.5 py-2.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-lg text-[13px]"
          >
            {item.kind === 'error' ? (
              <AlertCircle className="w-4 h-4 text-[var(--sev-critical)] shrink-0" />
            ) : (
              <CheckCircle2 className="w-4 h-4 text-[var(--sev-low)] shrink-0" />
            )}
            <span className="flex-1">{item.message}</span>
            <button
              type="button"
              aria-label="Dismiss"
              onClick={() => setItems((prev) => prev.filter((x) => x.id !== item.id))}
              className="text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </motion.div>
        ))}
      </AnimatePresence>
    </section>
  );
}
