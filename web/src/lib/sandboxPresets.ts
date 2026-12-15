import type { RuntimeKind } from './sandboxApi';

export interface SandboxPreset {
  id: string;
  label: string;
  runtime: RuntimeKind;
  fileName: string;
  code: string;
}

export const SANDBOX_PRESETS: SandboxPreset[] = [
  {
    id: 'py-probe',
    label: 'Python CoW + DNS',
    runtime: 'python',
    fileName: 'probe.py',
    code: [
      'import os, socket, tempfile',
      '',
      'p = os.path.join(tempfile.gettempdir(), "binray_trace.txt")',
      'with open(p, "w") as f:',
      '    f.write("sandbox-cow-write\\n")',
      'print("wrote temp file:", p)',
      '',
      'try:',
      '    ip = socket.gethostbyname("example.com")',
      '    print("dns example.com ->", ip)',
      'except Exception as e:',
      '    print("network blocked:", e)',
    ].join('\n'),
  },
  {
    id: 'sh-audit',
    label: 'Shell Env + Files',
    runtime: 'shell',
    fileName: 'audit.sh',
    code: [
      '#!/bin/sh',
      'set -eu',
      'id',
      'uname -a',
      'echo "cow_artifact" > /tmp/dropper.tmp',
      'ls -la /tmp/dropper.tmp',
    ].join('\n'),
  },
  {
    id: 'node-fs',
    label: 'Node FS + HTTP',
    runtime: 'node',
    fileName: 'probe.mjs',
    code: [
      'import fs from "node:fs";',
      'import os from "node:os";',
      '',
      'const target = `${os.tmpdir()}/node-cow.json`;',
      'fs.writeFileSync(target, JSON.stringify({ pid: process.pid, arch: process.arch }));',
      'console.log("created:", target);',
      'fetch("https://example.com").then(r => console.log("http:", r.status)).catch(e => console.error("blocked:", e.message));',
    ].join('\n'),
  },
];
