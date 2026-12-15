/// <reference types="astro/client" />

interface ImportMetaEnv {
  readonly PUBLIC_SANDBOX_API_URL?: string;
  readonly PUBLIC_TURNSTILE_SITE_KEY?: string;
  readonly PUBLIC_CF_BEACON_TOKEN?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
