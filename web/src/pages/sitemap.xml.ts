import type { APIRoute } from 'astro';
import { TOOLS, localizePath } from '../i18n/tools';

export const prerender = true;

export const GET: APIRoute = ({ site }) => {
  const origin = (site?.toString() ?? 'https://binray.dev').replace(/\/+$/, '');
  const basePaths = ['/', ...TOOLS.map((t) => t.path), '/privacy', '/terms'];
  const locales = ['en', 'tr'] as const;

  const entries = basePaths.flatMap((basePath) =>
    locales.map((loc) => {
      const locHref = `${origin}${localizePath(basePath, loc)}`;
      const enHref = `${origin}${localizePath(basePath, 'en')}`;
      const trHref = `${origin}${localizePath(basePath, 'tr')}`;
      return [
        '  <url>',
        `    <loc>${locHref}</loc>`,
        `    <xhtml:link rel="alternate" hreflang="en" href="${enHref}" />`,
        `    <xhtml:link rel="alternate" hreflang="tr" href="${trHref}" />`,
        `    <xhtml:link rel="alternate" hreflang="x-default" href="${enHref}" />`,
        '  </url>',
      ].join('\n');
    })
  );

  const xml = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">',
    ...entries,
    '</urlset>',
    '',
  ].join('\n');

  return new Response(xml, {
    headers: { 'Content-Type': 'application/xml; charset=utf-8' },
  });
};
