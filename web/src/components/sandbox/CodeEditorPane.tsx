import React, { useMemo } from 'react';
import CodeMirror from '@uiw/react-codemirror';
import { python } from '@codemirror/lang-python';
import { javascript } from '@codemirror/lang-javascript';
import { oneDark } from '@codemirror/theme-one-dark';
import type { RuntimeKind } from '../../lib/sandboxApi';

interface Props {
  value: string;
  runtime: RuntimeKind;
  isDark: boolean;
  onChange: (code: string) => void;
}

export default function CodeEditorPane({ value, runtime, isDark, onChange }: Props) {
  const extensions = useMemo(() => {
    if (runtime === 'python') return [python()];
    if (runtime === 'node') return [javascript()];
    return [];
  }, [runtime]);

  return (
    <CodeMirror
      value={value}
      height="288px"
      theme={isDark ? oneDark : 'light'}
      extensions={extensions}
      onChange={onChange}
      basicSetup={{ lineNumbers: true, foldGutter: true, highlightActiveLine: true }}
    />
  );
}
