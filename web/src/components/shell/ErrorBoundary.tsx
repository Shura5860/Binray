import React from 'react';

interface Props {
  label?: string;
  resetLabel?: string;
  children: React.ReactNode;
}

interface State {
  error: Error | null;
}

export class ErrorBoundary extends React.Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div
        role="alert"
        className="border border-[var(--sev-critical)] bg-[var(--sev-critical-bg)] p-5 font-mono text-xs space-y-3"
      >
        <div className="uppercase tracking-wider font-semibold text-[var(--sev-critical)]">
          {this.props.label ?? 'WORKBENCH RENDER FAULT'}
        </div>
        <p className="text-[var(--text-secondary)] break-words">{this.state.error.message}</p>
        <button
          type="button"
          onClick={() => this.setState({ error: null })}
          className="px-3 py-1.5 border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)] hover:border-[var(--copper)] cursor-pointer"
        >
          {this.props.resetLabel ?? 'Reset panel'}
        </button>
      </div>
    );
  }
}
