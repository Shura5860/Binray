export type Locale = 'en' | 'tr';

export type ToolId =
  | 'elf-pe-binary'
  | 'pcap-viewer'
  | 'sqlite-viewer'
  | 'gguf-model'
  | 'pdf-security'
  | 'detonate';

export interface ToolMeta {
  id: ToolId;
  path: string;
  layer: 'wasm' | 'sandbox';
  shortLabel: string;
  formats: string;
  title: Record<Locale, string>;
  summary: Record<Locale, string>;
}

export interface UiDictionary {
  siteTagline: string;
  zeroUploadNote: string;
  navTools: string;
  themeLight: string;
  themeDark: string;
  homeTitle: string;
  homeHeading: string;
  homeLead: string;
  dropPrompt: string;
  dropHint: string;
  selectFile: string;
  trySamples: string;
  analyzing: string;
  overviewKind: string;
  overviewSize: string;
  overviewSha256: string;
  overviewEntropy: string;
  overviewFindings: string;
  openInspector: string;
  noFindings: string;
  directoryHeading: string;
  colTool: string;
  colFormats: string;
  colEngine: string;
  colRoute: string;
  layerWasm: string;
  layerSandbox: string;
  footerZeroUpload: string;
  footerPoweredBy: string;
  tabOverview: string;
  tabFormat: string;
  tabEntropy: string;
  tabStrings: string;
  tabHex: string;
  downloadJson: string;
  copySha256: string;
  copied: string;
  filterPlaceholder: string;
  prevPage: string;
  nextPage: string;
  jumpOffset: string;
  techReference: string;
  whatItInspects: string;
  allSeverities: string;
  offsetLabel: string;
  noEntropyBins: string;
  entropyThresholdNote: string;
  modeIocs: string;
  modeStrings: string;
  allEncodings: string;
  showingFirstRows: string;
  noMatches: string;
  bytesPageLabel: string;
  noFormatDetails: string;
  sandboxGatewayOnline: string;
  sandboxGatewayOffline: string;
  sandboxWorkersFree: string;
  sandboxRuntimeLabel: string;
  sandboxNetworkLabel: string;
  sandboxPresetOffline: string;
  sandboxPresetTap: string;
  sandboxLoadFile: string;
  sandboxRunBtn: string;
  sandboxServerNotice: string;
  sandboxCancelBtn: string;
  sandboxRunning: string;
  sandboxPhaseStarted: string;
  sandboxPhaseStatic: string;
  sandboxPhaseComplete: string;
  sandboxTabOutput: string;
  sandboxTabCow: string;
  sandboxTabNet: string;
  sandboxTabSyscalls: string;
  sandboxTabToml: string;
  sandboxTabFindings: string;
  sandboxCopyToml: string;
  sandboxDownloadToml: string;
  sandboxNoStdout: string;
  sandboxNoCow: string;
  sandboxNoNet: string;
  sandboxNoSyscalls: string;
  sandboxFileTooLarge: string;
  sandboxLimitTimeSuffix: string;
  sandboxLimitScriptSuffix: string;
  sandboxReadyLabel: string;
  copyMarkdown: string;
  copiedShaMsg: string;
  copiedMarkdownMsg: string;
  downloadedJsonMsg: string;
  cmdkPlaceholder: string;
  cmdkEmpty: string;
  cmdkModules: string;
  cmdkSamples: string;
  cmdkActions: string;
  cmdkToggleTheme: string;
  cmdkSwitchLang: string;
  livePreviewLabel: string;
  dropAnywhere: string;
}
